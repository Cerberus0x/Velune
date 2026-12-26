//! Streaming, bounded MP4 top-level `uuid` appearance adapter for Apate Safe V2 candidate
//! (`0.1-candidate`, NOT FROZEN).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero external crate dependencies beyond workspace
//! `apate-core` and `std`, implementing `SPEC.md §9` and `INTERFACES.md` (`P1-05-MP4-01`,
//! `P1-05-32BIT-01`, `P1-05-IO-01`, `P1-05-CANCEL-01`).
//!
//! Security boundary (`SPEC.md §9.4`):
//! - The public MP4 cover (video/audio tracks, subtitles, container metadata) has NO
//!   cryptographic confidentiality or authenticity guarantee.
//! - `apate-core` is strictly isolated from MP4 framing via `OffsetSliceReader`; outer MP4
//!   offsets, filenames, and tracks never participate in key derivation or AEAD AAD.
//! - Once an Apate Safe V2 candidate `uuid` box is matched, any subsequent truncation,
//!   duplication, invalid header, unsupported version, or AEAD failure NEVER falls back to
//!   Legacy V1 (`ADR-02`).

#![forbid(unsafe_code)]

#[cfg(feature = "covers")]
pub mod lf;
pub mod scan;
pub mod wrap;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use apate_core::{
    unlock, verify_all_with_note, ApateError, AppearanceVerifyNote, Budget, CancelToken,
    ProgressSink, RandomReadAt, SessionHandle, UnlockCredential, VerifyAllReport,
};

pub use scan::{
    inspect_container, open_apate_payload, scan_mp4_top_level, validate_cover_mp4_for_wrap,
    ContainerKind, CoverMp4Validation, Mp4ScanOutcome, OpenedApateContainer,
};
pub use wrap::{
    create_mp4_wrapped, encode_apate_uuid_box_header, encode_apate_uuid_box_header_with_options,
    extract_standalone_apate, rewrap_mp4_cover, CopyVerificationStatus, EncodedUuidBoxHeader,
    ExtractApateResult, Mp4CreateResult, Mp4WrappingArchiveSink, RewrapMp4Result, WrapOptions,
};

/// Candidate 16-byte MP4 top-level `uuid` identifier (`0.1-candidate`, NOT FROZEN).
///
/// Canonical UUID string: `41504154-4556-4230-8001-617061746532`.
pub const APATE_V2_CANDIDATE_UUID: [u8; 16] = [
    0x41, 0x50, 0x41, 0x54, 0x45, 0x56, 0x42, 0x30, 0x80, 0x01, 0x61, 0x70, 0x61, 0x74, 0x65, 0x32,
];

/// Canonical hyphenated string representation of [`APATE_V2_CANDIDATE_UUID`].
pub const APATE_V2_CANDIDATE_UUID_STR: &str = "41504154-4556-4230-8001-617061746532";

/// Fixed streaming buffer size (`64 KiB`, `<= 64 KiB` per `P1-05-MP4-01`).
pub const MP4_STREAM_COPY_BUF_SIZE: usize = 65_536;

/// Header size of a 32-bit MP4 `uuid` box: `size (4) + "uuid" (4) + usertype (16) = 24 B`.
pub const MP4_UUID_HEADER_32_LEN: u64 = 24;

/// Header size of a 64-bit `largesize` MP4 `uuid` box: `1 (4) + "uuid" (4) + largesize (8) + usertype (16) = 32 B`.
pub const MP4_UUID_HEADER_64_LEN: u64 = 32;

/// Maximum `.apate` payload length that fits in a 32-bit `uuid` box (`u32::MAX - 24`).
pub const MP4_UUID_32_MAX_PAYLOAD_LEN: u64 = (u32::MAX as u64) - MP4_UUID_HEADER_32_LEN;

// Compile-time guard verifying our UUID constant stays byte-identical to `apate-core`.
const _: () = {
    let mut i = 0;
    while i < 16 {
        assert!(APATE_V2_CANDIDATE_UUID[i] == apate_core::constants::APATE_V2_CANDIDATE_UUID[i]);
        i += 1;
    }
};

/// Unlocks either a standalone `.apate` archive or an MP4-wrapped `.mp4` archive via
/// strict `OffsetSliceReader` isolation (`SPEC.md §9.2`, `INTERFACES.md §4.4`).
pub fn unlock_container(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<(OpenedApateContainer, SessionHandle), ApateError> {
    cancel.check()?;
    let opened = open_apate_payload(source, budget, cancel)?;
    let session = unlock(Arc::clone(&opened.payload_source), credential, budget, cancel)?;
    Ok((opened, session))
}

/// Performs an independent, full, uncached verification of either a standalone `.apate`
/// archive or an MP4-wrapped `.mp4` archive (`SPEC.md §8, §9.2`, `INTERFACES.md §4.8`).
///
/// For MP4-wrapped containers, sets `appearance_note.public_media_not_cryptographically_authenticated = true`.
pub fn verify_container(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<(OpenedApateContainer, VerifyAllReport), ApateError> {
    cancel.check()?;
    let opened = open_apate_payload(source, budget, cancel)?;
    let note = if opened.is_mp4_wrapped() {
        Some(AppearanceVerifyNote {
            public_media_not_cryptographically_authenticated: true,
        })
    } else {
        None
    };
    let report = verify_all_with_note(
        Arc::clone(&opened.payload_source),
        credential,
        budget,
        note,
        progress,
        cancel,
        opened.is_mp4_wrapped(),
    )?;
    Ok((opened, report))
}
