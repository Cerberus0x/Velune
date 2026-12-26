//! Streaming MP4 `uuid` wrapping, cover replacement (`rewrap_mp4_cover`), and lossless
//! standalone `.apate` extraction (`extract_standalone_apate`) (`SPEC.md §9.1, §9.4`, `P1-05-MP4-01`).

use std::sync::Arc;

use apate_core::constants::MAX_ARCHIVE_TOTAL_LEN;
use apate_core::{
    create, verify_all, verify_all_with_note, ApateError, AppearanceSpec, AppearanceVerifyNote,
    ArchiveTargetSink, Budget, CancelToken, CleanupReport, CreateCredentials, CreatePlan,
    CreateResult, EntityIdentity, InspectMode, OffsetSliceReader, ProgressEvent, ProgressSink,
    PublicHeader, RandomReadAt, UnlockCredential, VerifyAllReport, VerifyStatus,
};

use crate::scan::{
    open_apate_payload, scan_mp4_top_level, validate_cover_mp4_for_wrap, ContainerKind,
    Mp4ScanOutcome,
};
use crate::{
    APATE_V2_CANDIDATE_UUID, MP4_STREAM_COPY_BUF_SIZE, MP4_UUID_32_MAX_PAYLOAD_LEN,
    MP4_UUID_HEADER_32_LEN, MP4_UUID_HEADER_64_LEN,
};

/// Options controlling MP4 `uuid` box encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WrapOptions {
    /// When `false` (production default per `SPEC.md §9.1`), uses a 24-byte 32-bit `size`
    /// header whenever `24 + apate_len <= u32::MAX` and automatically upgrades to a 32-byte
    /// 64-bit `largesize` header otherwise.
    /// When `true`, forces the 32-byte 64-bit `largesize` header even for small payloads
    /// (useful for `TV-M01-03` player interoperability tests).
    pub force_largesize: bool,
}

/// Big-Endian ISO BMFF `uuid` box header for an Apate Safe V2 candidate payload (`SPEC.md §9.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodedUuidBoxHeader {
    Standard32([u8; 24]),
    Large64([u8; 32]),
}

impl EncodedUuidBoxHeader {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Standard32(b) => b,
            Self::Large64(b) => b,
        }
    }

    #[inline]
    pub fn len(&self) -> u64 {
        match self {
            Self::Standard32(_) => MP4_UUID_HEADER_32_LEN,
            Self::Large64(_) => MP4_UUID_HEADER_64_LEN,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        false
    }

    #[inline]
    pub fn used_largesize(&self) -> bool {
        matches!(self, Self::Large64(_))
    }
}

/// Encodes an ISO BMFF Big-Endian `uuid` box header using default `SPEC.md §9.1` sizing:
/// 32-bit `size` if `24 + apate_len <= u32::MAX`, otherwise 64-bit `largesize`.
pub fn encode_apate_uuid_box_header(apate_len: u64) -> Result<EncodedUuidBoxHeader, ApateError> {
    encode_apate_uuid_box_header_with_options(apate_len, &WrapOptions::default())
}

/// Encodes an ISO BMFF Big-Endian `uuid` box header with explicit [`WrapOptions`].
pub fn encode_apate_uuid_box_header_with_options(
    apate_len: u64,
    options: &WrapOptions,
) -> Result<EncodedUuidBoxHeader, ApateError> {
    if apate_len > MAX_ARCHIVE_TOTAL_LEN {
        return Err(ApateError::resource_limit(
            "mp4_payload_exceeds_1tib",
            "Apate payload length exceeds 1 TiB normative ceiling",
            Some(apate_len),
        ));
    }

    if !options.force_largesize && apate_len <= MP4_UUID_32_MAX_PAYLOAD_LEN {
        let total = MP4_UUID_HEADER_32_LEN
            .checked_add(apate_len)
            .ok_or_else(|| {
                ApateError::resource_limit("mp4_box_size_overflow", "MP4 32-bit box size overflow", None)
            })?;
        let total_u32 = u32::try_from(total).map_err(|_| {
            ApateError::resource_limit("mp4_box_size_u32_overflow", "MP4 32-bit box size overflow", None)
        })?;
        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&total_u32.to_be_bytes());
        hdr[4..8].copy_from_slice(b"uuid");
        hdr[8..24].copy_from_slice(&APATE_V2_CANDIDATE_UUID);
        Ok(EncodedUuidBoxHeader::Standard32(hdr))
    } else {
        let total = MP4_UUID_HEADER_64_LEN
            .checked_add(apate_len)
            .ok_or_else(|| {
                ApateError::resource_limit("mp4_largesize_overflow", "MP4 64-bit largesize overflow", None)
            })?;
        let mut hdr = [0u8; 32];
        hdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        hdr[4..8].copy_from_slice(b"uuid");
        hdr[8..16].copy_from_slice(&total.to_be_bytes());
        hdr[16..32].copy_from_slice(&APATE_V2_CANDIDATE_UUID);
        Ok(EncodedUuidBoxHeader::Large64(hdr))
    }
}

/// Honest verification status for cover replacement (`rewrap_mp4_cover`) and standalone extraction
/// (`extract_standalone_apate`), strictly preventing false `VERIFIED_ALL` claims when no
/// decryption credential was supplied (`SPEC.md §8`, `S02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyVerificationStatus {
    /// Independently reopened, verified container framing + byte-for-byte fidelity, AND passed
    /// full cryptographic `verify_all` using the caller-supplied credential.
    VerifiedAll,
    /// Independently reopened and verified MP4 framing, `PublicHeader` (`header_sha256`), and
    /// exact byte-for-byte stream fidelity against source (cryptographic AEAD was not executed
    /// because no credential was supplied).
    ReopenByteVerified,
    /// Destination target does not support independent readback.
    WriteUnverified,
}

impl CopyVerificationStatus {
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifiedAll => "VERIFIED_ALL",
            Self::ReopenByteVerified => "REOPEN_BYTE_VERIFIED",
            Self::WriteUnverified => "WRITE_UNVERIFIED",
        }
    }
}

/// Result of creating a new MP4-wrapped Safe V2 archive via [`create_mp4_wrapped`].
pub struct Mp4CreateResult {
    pub create_result: CreateResult,
    pub total_mp4_len: u64,
    pub cover_len: u64,
    pub box_offset: u64,
    pub box_len: u64,
    pub payload_offset: u64,
    pub payload_len: u64,
    pub used_largesize: bool,
    pub mp4_box_count: u32,
}

/// Result of replacing the public MP4 cover via [`rewrap_mp4_cover`].
pub struct RewrapMp4Result {
    pub total_mp4_len: u64,
    pub cover_len: u64,
    pub box_offset: u64,
    pub box_len: u64,
    pub payload_offset: u64,
    pub payload_len: u64,
    pub used_largesize: bool,
    pub mp4_box_count: u32,
    pub verification_status: CopyVerificationStatus,
    pub verify_report: Option<VerifyAllReport>,
    pub source_was_mp4_wrapped: bool,
}

/// Result of extracting a standalone `.apate` container from an MP4 wrapper via
/// [`extract_standalone_apate`].
pub struct ExtractApateResult {
    pub payload_len: u64,
    pub source_mp4_box_count: u32,
    pub source_used_largesize: bool,
    pub verification_status: CopyVerificationStatus,
    pub verify_report: Option<VerifyAllReport>,
}

/// `ArchiveTargetSink` adapter that streams a validated public cover MP4 + Big-Endian Apate
/// `uuid` box header lazily before the `.apate` payload bytes, and on `finish()` independently
/// re-scans the written MP4 file and returns a strictly isolated `OffsetSliceReader` for
/// mandatory post-write `apate_core::verify_all` BEFORE `commit()`!
pub struct Mp4WrappingArchiveSink<S: ArchiveTargetSink> {
    inner: S,
    cover: Arc<dyn RandomReadAt>,
    cover_len: u64,
    cover_box_count: u32,
    uuid_header: EncodedUuidBoxHeader,
    expected_apate_len: u64,
    budget: Budget,
    cancel: CancelToken,
    prefix_written: bool,
    written_payload_bytes: u64,
}

impl<S: ArchiveTargetSink> Mp4WrappingArchiveSink<S> {
    /// Constructs a wrapping sink from a pre-validated cover MP4 and encoded `uuid` box header.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: S,
        cover: Arc<dyn RandomReadAt>,
        cover_len: u64,
        cover_box_count: u32,
        uuid_header: EncodedUuidBoxHeader,
        expected_apate_len: u64,
        budget: Budget,
        cancel: CancelToken,
    ) -> Self {
        Self {
            inner,
            cover,
            cover_len,
            cover_box_count,
            uuid_header,
            expected_apate_len,
            budget,
            cancel,
            prefix_written: false,
            written_payload_bytes: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn ensure_prefix_written(&mut self) -> Result<(), ApateError> {
        if self.prefix_written {
            return Ok(());
        }
        stream_copy_random_read_at(
            self.cover.as_ref(),
            0,
            self.cover_len,
            &mut self.inner,
            &self.cancel,
        )?;
        self.cancel.check()?;
        self.inner.write_all(self.uuid_header.as_slice())?;
        self.prefix_written = true;
        Ok(())
    }
}

impl<S: ArchiveTargetSink> ArchiveTargetSink for Mp4WrappingArchiveSink<S> {
    fn entity_id(&self) -> Option<EntityIdentity> {
        self.inner.entity_id()
    }

    fn supports_readback(&self) -> bool {
        self.inner.supports_readback()
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.cancel.check()?;
        self.ensure_prefix_written()?;
        let new_written = self
            .written_payload_bytes
            .checked_add(buf.len() as u64)
            .ok_or_else(|| {
                ApateError::corrupt(
                    "mp4_payload_write_overflow",
                    "written Apate payload length overflowed u64",
                )
            })?;
        if new_written > self.expected_apate_len {
            return Err(ApateError::corrupt(
                "mp4_payload_write_exceeded_plan",
                "written Apate payload exceeded planned uuid box payload length",
            ));
        }
        self.inner.write_all(buf)?;
        self.written_payload_bytes = new_written;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        self.cancel.check()?;
        self.ensure_prefix_written()?;
        self.inner.flush()
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        self.cancel.check()?;
        if self.written_payload_bytes != self.expected_apate_len {
            return Err(ApateError::corrupt(
                "mp4_payload_write_len_mismatch",
                "written Apate payload length did not match declared uuid box payload length",
            ));
        }
        let reopened_opt = self.inner.finish()?;
        let Some(reopened) = reopened_opt else {
            return Ok(None);
        };

        let expected_box_len = self
            .uuid_header
            .len()
            .checked_add(self.expected_apate_len)
            .ok_or_else(|| {
                ApateError::corrupt("mp4_box_len_overflow", "MP4 uuid box length overflow")
            })?;
        let expected_total_len = self
            .cover_len
            .checked_add(expected_box_len)
            .ok_or_else(|| {
                ApateError::corrupt("mp4_total_len_overflow", "MP4 total length overflow")
            })?;
        if reopened.len() != expected_total_len {
            return Err(ApateError::corrupt(
                "mp4_reopen_len_mismatch",
                "independently reopened MP4 length did not match expected wrapped size",
            ));
        }

        // Re-scan the written MP4 top-level structure from offset 0 through EOF!
        match scan_mp4_top_level(
            reopened.as_ref(),
            InspectMode::SafeV2Only,
            &self.budget,
            &self.cancel,
        )? {
            Mp4ScanOutcome::ApatePayload {
                box_offset,
                box_len,
                payload_offset,
                payload_len,
                used_largesize,
                mp4_box_count,
            } => {
                let expected_payload_offset = self
                    .cover_len
                    .checked_add(self.uuid_header.len())
                    .ok_or_else(|| {
                        ApateError::corrupt(
                            "mp4_payload_offset_overflow",
                            "MP4 payload offset overflow",
                        )
                    })?;
                if box_offset != self.cover_len
                    || box_len != expected_box_len
                    || payload_offset != expected_payload_offset
                    || payload_len != self.expected_apate_len
                    || used_largesize != self.uuid_header.used_largesize()
                    || mp4_box_count != self.cover_box_count.saturating_add(1)
                {
                    return Err(ApateError::corrupt(
                        "mp4_reopen_layout_mismatch",
                        "reopened MP4 uuid box layout did not match expected geometry",
                    ));
                }

                // Stream-verify cover prefix bytes match source cover (catches mid-copy cover drift).
                stream_compare_random_read_at(
                    self.cover.as_ref(),
                    0,
                    reopened.as_ref(),
                    0,
                    self.cover_len,
                    &self.cancel,
                )?;

                // Hand ONLY the isolated OffsetSliceReader to `apate_core::verify_all`!
                let slice = OffsetSliceReader::new(reopened, payload_offset, payload_len)?;
                Ok(Some(Arc::new(slice)))
            }
            _ => Err(ApateError::corrupt(
                "mp4_reopen_missing_payload",
                "reopened MP4 did not validate as containing a unique Apate uuid box",
            )),
        }
    }

    fn commit(&mut self) -> Result<(), ApateError> {
        self.inner.commit()
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.inner.abort_and_cleanup()
    }
}

/// Creates a new MP4-wrapped Safe V2 snapshot by streaming the validated public cover MP4,
/// appending the Big-Endian `uuid` box header, streaming the newly encrypted `.apate` payload
/// via `apate_core::create`, independently reopening and running full `scan_mp4_top_level` +
/// `verify_all` over `OffsetSliceReader`, and atomically committing ONLY on full verification
/// (`SPEC.md §9.1–§9.4`, `P1-05-MP4-01`).
///
/// Rejects invalid covers (including `size == 0` boxes -> `UNSUPPORTED(1)`, existing Apate UUID ->
/// `CORRUPT(2)`, excess boxes -> `RESOURCE_LIMIT(6)`) and same-source targets
/// (`SAME_SOURCE_TARGET(14)`) BEFORE writing a single byte, NEVER silently falling back to a
/// standalone `.apate` file.
#[allow(clippy::too_many_arguments)]
pub fn create_mp4_wrapped<S: ArchiveTargetSink>(
    plan: &CreatePlan,
    creds: &CreateCredentials,
    cover: Arc<dyn RandomReadAt>,
    options: &WrapOptions,
    budget: &Budget,
    target_entity_id: Option<&EntityIdentity>,
    mut target: S,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<Mp4CreateResult, ApateError> {
    let abort_early = |sink: &mut S, err: ApateError| -> ApateError {
        let cleanup = sink.abort_and_cleanup();
        err.with_cleanup(cleanup)
    };

    // Entry first check: CancelToken -> 0 reads, 0 writes (`P1-05-CANCEL-01`).
    if let Err(e) = cancel.check() {
        return Err(abort_early(&mut target, e));
    }
    if let Err(e) = budget.validate() {
        return Err(abort_early(&mut target, e));
    }

    // Block SameSourceTarget against cover MP4 BEFORE touching cover or writing anything (`P1-05-MP4-01`).
    let effective_target_eid = target.entity_id().or_else(|| target_entity_id.cloned());
    if let (Some(ref teid), Some(ceid)) = (&effective_target_eid, cover.entity_id()) {
        if teid == &ceid {
            return Err(abort_early(
                &mut target,
                ApateError::same_source_target(
                    "create_mp4_same_cover_target",
                    "output MP4 target resolves to the same entity as the public cover MP4",
                ),
            ));
        }
    }

    let cover_val = match validate_cover_mp4_for_wrap(cover.as_ref(), budget, cancel) {
        Ok(v) => v,
        Err(e) => return Err(abort_early(&mut target, e)),
    };

    // Resulting MP4 has `cover_box_count + 1` top-level boxes; enforce budget before writing!
    let result_box_count = match cover_val.mp4_box_count.checked_add(1) {
        Some(n) if n <= budget.max_mp4_top_level_boxes => n,
        _ => {
            return Err(abort_early(
                &mut target,
                ApateError::resource_limit(
                    "mp4_wrapped_box_count_exceeds_budget",
                    "wrapped MP4 top-level box count (cover + uuid) exceeds budget",
                    Some(cover_val.mp4_box_count as u64 + 1),
                ),
            ));
        }
    };

    let apate_len = plan.estimated_archive_bytes;
    let uuid_header = match encode_apate_uuid_box_header_with_options(apate_len, options) {
        Ok(h) => h,
        Err(e) => return Err(abort_early(&mut target, e)),
    };

    let box_len = match uuid_header.len().checked_add(apate_len) {
        Some(v) => v,
        None => {
            return Err(abort_early(
                &mut target,
                ApateError::resource_limit(
                    "mp4_box_len_overflow",
                    "MP4 uuid box length overflows u64",
                    None,
                ),
            ));
        }
    };
    let total_mp4_len = match cover_val.file_len.checked_add(box_len) {
        Some(v) => v,
        None => {
            return Err(abort_early(
                &mut target,
                ApateError::resource_limit(
                    "mp4_total_len_overflow",
                    "wrapped MP4 total length overflows u64",
                    None,
                ),
            ));
        }
    };
    let payload_offset = match cover_val.file_len.checked_add(uuid_header.len()) {
        Some(v) => v,
        None => {
            return Err(abort_early(
                &mut target,
                ApateError::resource_limit(
                    "mp4_payload_offset_overflow",
                    "MP4 payload offset overflows u64",
                    None,
                ),
            ));
        }
    };

    let mut wrapping_sink = Mp4WrappingArchiveSink::new(
        target,
        cover,
        cover_val.file_len,
        cover_val.mp4_box_count,
        uuid_header,
        apate_len,
        budget.clone(),
        cancel.clone(),
    );

    let mut create_result = create(
        plan,
        creds,
        &AppearanceSpec::StandaloneApate,
        &mut wrapping_sink,
        progress,
        cancel,
    )?;

    // Annotate verify_report with mandatory MP4 appearance disclaimer (`INTERFACES.md §4.8`).
    if let Some(ref mut report) = create_result.verify_report {
        report.appearance_note = Some(AppearanceVerifyNote {
            public_media_not_cryptographically_authenticated: true,
        });
    }

    Ok(Mp4CreateResult {
        create_result,
        total_mp4_len,
        cover_len: cover_val.file_len,
        box_offset: cover_val.file_len,
        box_len,
        payload_offset,
        payload_len: apate_len,
        used_largesize: uuid_header.used_largesize(),
        mp4_box_count: result_box_count,
    })
}

/// Replaces the outer public MP4 cover of an existing standalone `.apate` OR MP4-wrapped `.mp4`
/// without altering a single byte of the encrypted `.apate` payload (`SPEC.md §1.3, §9.4`).
///
/// - Pre-cancel check: 0 reads, 0 writes (`CANCELLED(5)`).
/// - Blocks `SameSourceTarget(14)` against BOTH `archive_source` and `new_cover` before writing.
/// - Streams `new_cover` and the raw `.apate` payload using a fixed `<= 64 KiB` buffer.
/// - Independently reopens the output target to verify MP4 top-level framing, `PublicHeader`,
///   and byte-for-byte stream fidelity (plus full cryptographic `verify_all_with_note` when
///   `verify_credential` is provided) BEFORE committing.
#[allow(clippy::too_many_arguments)]
pub fn rewrap_mp4_cover(
    archive_source: Arc<dyn RandomReadAt>,
    new_cover: Arc<dyn RandomReadAt>,
    options: &WrapOptions,
    budget: &Budget,
    target_entity_id: Option<&EntityIdentity>,
    target: &mut dyn ArchiveTargetSink,
    verify_credential: Option<UnlockCredential>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<RewrapMp4Result, ApateError> {
    // Entry first check: CancelToken -> 0 reads, 0 writes (`P1-05-CANCEL-01`).
    cancel.check()?;
    budget.validate()?;

    if !archive_source.can_seek() || !new_cover.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "archive source and cover MP4 must support random positioning",
        ));
    }

    // Block SameSourceTarget against BOTH `archive_source` and `new_cover` BEFORE writing.
    let effective_target_eid = target.entity_id().or_else(|| target_entity_id.cloned());
    if let Some(ref teid) = effective_target_eid {
        if archive_source.entity_id().as_ref() == Some(teid) {
            return Err(ApateError::same_source_target(
                "rewrap_same_archive_target",
                "output MP4 target resolves to the same entity as the source archive",
            ));
        }
        if new_cover.entity_id().as_ref() == Some(teid) {
            return Err(ApateError::same_source_target(
                "rewrap_same_cover_target",
                "output MP4 target resolves to the same entity as the new cover MP4",
            ));
        }
    }

    // Open & validate existing archive (supports both standalone `.apate` and MP4-wrapped `.mp4`).
    let opened = open_apate_payload(archive_source, budget, cancel)?;
    let source_was_mp4_wrapped = opened.is_mp4_wrapped();
    let source_header = PublicHeader::parse_and_validate(
        opened.payload_source.as_ref(),
        budget,
        cancel,
        source_was_mp4_wrapped,
    )?;
    let payload_len = opened.payload_source.len();

    // Validate new public cover MP4.
    let cover_val = validate_cover_mp4_for_wrap(new_cover.as_ref(), budget, cancel)?;
    let result_box_count = cover_val
        .mp4_box_count
        .checked_add(1)
        .filter(|&n| n <= budget.max_mp4_top_level_boxes)
        .ok_or_else(|| {
            ApateError::resource_limit(
                "mp4_rewrap_box_count_exceeds_budget",
                "rewrapped MP4 top-level box count exceeds budget",
                Some(cover_val.mp4_box_count as u64 + 1),
            )
        })?;

    let uuid_header = encode_apate_uuid_box_header_with_options(payload_len, options)?;
    let box_len = uuid_header.len().checked_add(payload_len).ok_or_else(|| {
        ApateError::resource_limit("mp4_box_len_overflow", "MP4 uuid box length overflows u64", None)
    })?;
    let total_mp4_len = cover_val.file_len.checked_add(box_len).ok_or_else(|| {
        ApateError::resource_limit(
            "mp4_total_len_overflow",
            "rewrapped MP4 total length overflows u64",
            None,
        )
    })?;
    let payload_offset = cover_val
        .file_len
        .checked_add(uuid_header.len())
        .ok_or_else(|| {
            ApateError::resource_limit(
                "mp4_payload_offset_overflow",
                "MP4 payload offset overflows u64",
                None,
            )
        })?;

    let abort_err = |sink: &mut dyn ArchiveTargetSink, err: ApateError| -> ApateError {
        let cleanup = sink.abort_and_cleanup();
        err.with_cleanup(cleanup)
    };

    // Stream write: new_cover || uuid_header || raw .apate payload (<= 64 KiB fixed buffer).
    if let Err(e) =
        stream_copy_random_read_at(new_cover.as_ref(), 0, cover_val.file_len, target, cancel)
    {
        return Err(abort_err(target, e));
    }
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.write_all(uuid_header.as_slice()) {
        return Err(abort_err(target, e));
    }
    if let Err(e) = stream_copy_random_read_at(
        opened.payload_source.as_ref(),
        0,
        payload_len,
        target,
        cancel,
    ) {
        return Err(abort_err(target, e));
    }
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.flush() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    let reopened_opt = match target.finish() {
        Ok(opt) => opt,
        Err(e) => return Err(abort_err(target, e)),
    };
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    // Post-write independent reopen verification!
    let (verification_status, verify_report) = if target.supports_readback() {
        if let Some(reopened) = reopened_opt {
            if reopened.len() != total_mp4_len {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "rewrap_reopen_len_mismatch",
                        "reopened rewrapped MP4 length mismatch",
                    ),
                ));
            }
            let scan_res = match scan_mp4_top_level(
                reopened.as_ref(),
                InspectMode::SafeV2Only,
                budget,
                cancel,
            ) {
                Ok(r) => r,
                Err(e) => return Err(abort_err(target, e)),
            };
            let Mp4ScanOutcome::ApatePayload {
                box_offset,
                box_len: scanned_box_len,
                payload_offset: scanned_payload_offset,
                payload_len: scanned_payload_len,
                used_largesize: scanned_largesize,
                mp4_box_count: scanned_boxes,
            } = scan_res
            else {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "rewrap_reopen_scan_failed",
                        "reopened rewrapped MP4 did not contain expected unique Apate uuid box",
                    ),
                ));
            };
            if box_offset != cover_val.file_len
                || scanned_box_len != box_len
                || scanned_payload_offset != payload_offset
                || scanned_payload_len != payload_len
                || scanned_largesize != uuid_header.used_largesize()
                || scanned_boxes != result_box_count
            {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "rewrap_reopen_layout_mismatch",
                        "reopened rewrapped MP4 layout did not match expected geometry",
                    ),
                ));
            }

            let reopened_slice = match OffsetSliceReader::new(
                Arc::clone(&reopened),
                scanned_payload_offset,
                scanned_payload_len,
            ) {
                Ok(s) => Arc::new(s),
                Err(e) => return Err(abort_err(target, e)),
            };

            let reopened_header =
                match PublicHeader::parse_and_validate(reopened_slice.as_ref(), budget, cancel, true)
                {
                    Ok(h) => h,
                    Err(e) => return Err(abort_err(target, e)),
                };
            if reopened_header.header_sha256() != source_header.header_sha256()
                || reopened_header.snapshot_id() != source_header.snapshot_id()
            {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "rewrap_reopen_header_mismatch",
                        "reopened rewrapped MP4 public header differed from source archive",
                    ),
                ));
            }

            // Byte-for-byte streaming comparison of cover + payload against originals.
            if let Err(e) = stream_compare_random_read_at(
                new_cover.as_ref(),
                0,
                reopened.as_ref(),
                0,
                cover_val.file_len,
                cancel,
            ) {
                return Err(abort_err(target, e));
            }
            if let Err(e) = stream_compare_random_read_at(
                opened.payload_source.as_ref(),
                0,
                reopened_slice.as_ref(),
                0,
                payload_len,
                cancel,
            ) {
                return Err(abort_err(target, e));
            }

            if let Some(cred) = verify_credential {
                let note = Some(AppearanceVerifyNote {
                    public_media_not_cryptographically_authenticated: true,
                });
                let report = match verify_all_with_note(
                    reopened_slice,
                    cred,
                    budget,
                    note,
                    progress,
                    cancel,
                    true,
                ) {
                    Ok(r) => r,
                    Err(e) => return Err(abort_err(target, e)),
                };
                if report.status != VerifyStatus::VerifiedAll {
                    return Err(abort_err(
                        target,
                        ApateError::corrupt(
                            "rewrap_post_write_verify_failed",
                            "independent post-write full verification failed after MP4 cover rewrap",
                        ),
                    ));
                }
                (CopyVerificationStatus::VerifiedAll, Some(report))
            } else {
                progress.on_progress(ProgressEvent {
                    bytes_done: total_mp4_len,
                    bytes_total: total_mp4_len,
                    items_done: 1,
                    items_total: 1,
                    current_object_id: None,
                });
                (CopyVerificationStatus::ReopenByteVerified, None)
            }
        } else {
            (CopyVerificationStatus::WriteUnverified, None)
        }
    } else {
        (CopyVerificationStatus::WriteUnverified, None)
    };

    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.commit() {
        if e.cleanup.is_some() {
            return Err(e);
        }
        return Err(abort_err(target, e));
    }

    Ok(RewrapMp4Result {
        total_mp4_len,
        cover_len: cover_val.file_len,
        box_offset: cover_val.file_len,
        box_len,
        payload_offset,
        payload_len,
        used_largesize: uuid_header.used_largesize(),
        mp4_box_count: result_box_count,
        verification_status,
        verify_report,
        source_was_mp4_wrapped,
    })
}

/// Losslessly extracts the standalone `.apate` container bytes from an MP4-wrapped `.mp4`
/// (`SPEC.md §9.2, §9.4`, fallback baseline recovery).
///
/// - Pre-cancel check: 0 reads, 0 writes (`CANCELLED(5)`).
/// - Blocks `SameSourceTarget(14)` before writing.
/// - Rejects non-MP4 inputs with `UNSUPPORTED(1)`, plain MP4 without Apate UUID with
///   `NO_APATE_PAYLOAD(13)`, and corrupt/duplicate MP4s with `CORRUPT(2)`.
/// - Streams payload bytes using a fixed `<= 64 KiB` buffer and performs independent reopen
///   byte-for-byte (plus optional full cryptographic `verify_all`) verification BEFORE commit.
#[allow(clippy::too_many_arguments)]
pub fn extract_standalone_apate(
    mp4_source: Arc<dyn RandomReadAt>,
    budget: &Budget,
    target_entity_id: Option<&EntityIdentity>,
    target: &mut dyn ArchiveTargetSink,
    verify_credential: Option<UnlockCredential>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<ExtractApateResult, ApateError> {
    // Entry first check: CancelToken -> 0 reads, 0 writes (`P1-05-CANCEL-01`).
    cancel.check()?;
    budget.validate()?;

    if !mp4_source.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "MP4 source does not support random positioning",
        ));
    }

    // Block SameSourceTarget BEFORE writing.
    let effective_target_eid = target.entity_id().or_else(|| target_entity_id.cloned());
    if let (Some(ref teid), Some(seid)) = (&effective_target_eid, mp4_source.entity_id()) {
        if teid == &seid {
            return Err(ApateError::same_source_target(
                "extract_same_source_target",
                "extracted .apate output target resolves to the same entity as the source MP4",
            ));
        }
    }

    let opened = open_apate_payload(mp4_source, budget, cancel)?;
    let ContainerKind::Mp4Uuid {
        payload_len,
        used_largesize: source_used_largesize,
        mp4_box_count: source_mp4_box_count,
        ..
    } = opened.container_kind
    else {
        return Err(ApateError::unsupported(
            "extract_input_not_mp4_wrapped",
            "extract-apate requires an MP4-wrapped Safe V2 input (input is already standalone .apate)",
        ));
    };

    let source_header =
        PublicHeader::parse_and_validate(opened.payload_source.as_ref(), budget, cancel, true)?;

    let abort_err = |sink: &mut dyn ArchiveTargetSink, err: ApateError| -> ApateError {
        let cleanup = sink.abort_and_cleanup();
        err.with_cleanup(cleanup)
    };

    if let Err(e) = stream_copy_random_read_at(
        opened.payload_source.as_ref(),
        0,
        payload_len,
        target,
        cancel,
    ) {
        return Err(abort_err(target, e));
    }
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.flush() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    let reopened_opt = match target.finish() {
        Ok(opt) => opt,
        Err(e) => return Err(abort_err(target, e)),
    };
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    let (verification_status, verify_report) = if target.supports_readback() {
        if let Some(reopened) = reopened_opt {
            if reopened.len() != payload_len {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "extract_reopen_len_mismatch",
                        "reopened standalone .apate length did not match MP4 payload length",
                    ),
                ));
            }
            let reopened_header =
                match PublicHeader::parse_and_validate(reopened.as_ref(), budget, cancel, false) {
                    Ok(h) => h,
                    Err(e) => return Err(abort_err(target, e)),
                };
            if reopened_header.header_sha256() != source_header.header_sha256()
                || reopened_header.snapshot_id() != source_header.snapshot_id()
            {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "extract_reopen_header_mismatch",
                        "reopened standalone .apate public header differed from MP4 payload",
                    ),
                ));
            }

            if let Err(e) = stream_compare_random_read_at(
                opened.payload_source.as_ref(),
                0,
                reopened.as_ref(),
                0,
                payload_len,
                cancel,
            ) {
                return Err(abort_err(target, e));
            }

            if let Some(cred) = verify_credential {
                let report = match verify_all(reopened, cred, budget, progress, cancel) {
                    Ok(r) => r,
                    Err(e) => return Err(abort_err(target, e)),
                };
                if report.status != VerifyStatus::VerifiedAll {
                    return Err(abort_err(
                        target,
                        ApateError::corrupt(
                            "extract_post_write_verify_failed",
                            "independent post-write full verification failed on extracted .apate",
                        ),
                    ));
                }
                (CopyVerificationStatus::VerifiedAll, Some(report))
            } else {
                progress.on_progress(ProgressEvent {
                    bytes_done: payload_len,
                    bytes_total: payload_len,
                    items_done: 1,
                    items_total: 1,
                    current_object_id: None,
                });
                (CopyVerificationStatus::ReopenByteVerified, None)
            }
        } else {
            (CopyVerificationStatus::WriteUnverified, None)
        }
    } else {
        (CopyVerificationStatus::WriteUnverified, None)
    };

    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.commit() {
        if e.cleanup.is_some() {
            return Err(e);
        }
        return Err(abort_err(target, e));
    }

    Ok(ExtractApateResult {
        payload_len,
        source_mp4_box_count,
        source_used_largesize,
        verification_status,
        verify_report,
    })
}

/// Streams exactly `len` bytes from `source` starting at `start_offset` into `sink` using a
/// single fixed `<= 64 KiB` buffer (`P1-05-MP4-01`, `P1-05-32BIT-01`).
fn stream_copy_random_read_at(
    source: &dyn RandomReadAt,
    start_offset: u64,
    len: u64,
    sink: &mut dyn ArchiveTargetSink,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let mut buf = vec![0u8; MP4_STREAM_COPY_BUF_SIZE];
    let mut copied: u64 = 0;

    while copied < len {
        cancel.check()?;
        let remaining = len - copied;
        let to_read_u64 = remaining.min(buf.len() as u64);
        let to_read = usize::try_from(to_read_u64).map_err(|_| {
            ApateError::resource_limit(
                "stream_copy_len_exceeds_usize",
                "stream copy chunk exceeds platform usize",
                Some(to_read_u64),
            )
        })?;
        let cur_offset = start_offset.checked_add(copied).ok_or_else(|| {
            ApateError::out_of_bounds("stream_copy_offset_overflow", "stream copy offset overflow")
        })?;
        source.read_exact_at(cur_offset, &mut buf[..to_read])?;
        sink.write_all(&buf[..to_read])?;
        copied = copied.checked_add(to_read_u64).ok_or_else(|| {
            ApateError::out_of_bounds("stream_copy_total_overflow", "stream copy count overflow")
        })?;
    }
    Ok(())
}

/// Stream-compares `len` bytes between `expected[expected_offset..]` and `actual[actual_offset..]`
/// in fixed `<= 64 KiB` buffers (`P1-05-MP4-01`, `P1-05-32BIT-01`).
fn stream_compare_random_read_at(
    expected: &dyn RandomReadAt,
    expected_offset: u64,
    actual: &dyn RandomReadAt,
    actual_offset: u64,
    len: u64,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let mut buf_a = vec![0u8; MP4_STREAM_COPY_BUF_SIZE];
    let mut buf_b = vec![0u8; MP4_STREAM_COPY_BUF_SIZE];
    let mut checked: u64 = 0;

    while checked < len {
        cancel.check()?;
        let remaining = len - checked;
        let chunk_u64 = remaining.min(buf_a.len() as u64);
        let chunk = usize::try_from(chunk_u64).map_err(|_| {
            ApateError::resource_limit(
                "stream_compare_len_exceeds_usize",
                "stream compare chunk exceeds platform usize",
                Some(chunk_u64),
            )
        })?;
        let off_a = expected_offset.checked_add(checked).ok_or_else(|| {
            ApateError::out_of_bounds("stream_compare_a_overflow", "expected offset overflow")
        })?;
        let off_b = actual_offset.checked_add(checked).ok_or_else(|| {
            ApateError::out_of_bounds("stream_compare_b_overflow", "actual offset overflow")
        })?;
        expected.read_exact_at(off_a, &mut buf_a[..chunk])?;
        actual.read_exact_at(off_b, &mut buf_b[..chunk])?;
        if buf_a[..chunk] != buf_b[..chunk] {
            return Err(ApateError::corrupt(
                "reopen_byte_comparison_mismatch",
                "independently reopened output bytes differed from source stream",
            ));
        }
        checked = checked.checked_add(chunk_u64).ok_or_else(|| {
            ApateError::out_of_bounds("stream_compare_total_overflow", "compared count overflow")
        })?;
    }
    Ok(())
}
