//! Two-pass sequential archive creation (`plan_create` + `create`) with mandatory post-write
//! reopen verification (`INTERFACES.md §4.2–4.3`, `P1-06-R1-card.md` §2 item 5).
//!
//! Pass 1 (`plan_create`):
//! - Excludes symlinks (never follows them; records `ExclusionReason::SymlinkNotSupported`).
//! - Blocks same-source-target (`SAME_SOURCE_TARGET(14)`).
//! - Streams every file and thumbnail once to compute exact `plain_len` and `content_sha256`.
//! - Computes exact header, manifest, payload offsets, and archive total length.
//! - Stores validated `Budget` snapshot inside `CreatePlan`.
//!
//! Pass 2 (`create`):
//! - Re-checks `CancelToken`, `SameSourceTarget`, passphrase/KDF bounds, and global KDF slot.
//! - Generates fresh random cryptographic materials exclusively from OS CSPRNG (`getrandom`).
//! - Writes Fixed Public Header -> Key Slots -> Encrypted Manifest -> Encrypted Payload sequentially.
//! - Detects any source length or SHA-256 drift between Pass 1 and Pass 2 -> immediately
//!   aborts, deletes temporary target (`abort_and_cleanup`), and returns `SOURCE_CHANGED(12)`.
//! - After `finish()`, if target supports readback, independently reopens and runs full
//!   `verify_all` BEFORE `commit()`; otherwise commits and honestly reports `WriteUnverified`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::budget::{Budget, CancelToken};
use crate::chunk::{chunk_plain_len_and_final, object_chunk_count, object_encoded_len, seal_chunk_in_place};
use crate::constants::*;
use crate::error::{ApateError, ApateErrorCode};
use crate::header::PublicHeader;
use crate::io::{
    ArchiveTargetSink, EntityIdentity, ProgressEvent, ProgressSink, ReopenableDataSource,
};
use crate::kdf::{derive_manifest_key, derive_object_stream_context, KdfProfile};
use crate::manifest::{
    encode_manifest_plain, is_valid_mime_bytes, seal_manifest_envelope, validate_entry_name,
    EntryKind, ManifestEntry,
};
use crate::recovery_key::{format_recovery_key, RecoveryKeyFormatted};
#[cfg(any(test, feature = "test-deterministic-rng"))]
use crate::rng::DeterministicCryptoMaterials;
use crate::rng::{generate_production_materials, SnapshotCryptoMaterials};
use crate::session::{verify_all, UnlockCredential, VerifyAllReport, VerifyStatus};

/// Output container appearance (`INTERFACES.md §4.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppearanceSpec {
    /// Standalone `.apate` snapshot container (guaranteed baseline format).
    StandaloneApate,
}

/// Capabilities of the destination target (`INTERFACES.md §4.2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetCapabilities {
    pub target_entity_id: Option<EntityIdentity>,
    pub supports_readback: bool,
}

/// Creation options supplied to `plan_create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOptions {
    pub chunk_size: u32,
    pub enable_recovery_key: bool,
    pub kdf_profile: KdfProfile,
    /// UTC milliseconds timestamp stored in ManifestHeader (`0` = omitted for privacy minimization).
    pub created_unix_ms: i64,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            enable_recovery_key: false,
            kdf_profile: KdfProfile::Standard,
            created_unix_ms: 0,
        }
    }
}

/// Optional thumbnail attached to a `SourceInputKind::File`.
pub struct ThumbnailInput {
    pub mime: Option<String>,
    pub data: Arc<dyn ReopenableDataSource>,
}

/// Input item variant for `plan_create`.
pub enum SourceInputKind {
    Dir,
    File {
        data: Arc<dyn ReopenableDataSource>,
        mime: Option<String>,
        mtime_unix_ms: Option<i64>,
        capture_unix_ms: Option<i64>,
        thumbnail: Option<ThumbnailInput>,
    },
    /// Symlink discovered during scanning; NEVER followed, always excluded with `SymlinkNotSupported`.
    Symlink,
}

/// Single input item supplied to `plan_create`.
pub struct SourceInput {
    /// Canonical relative path using `/` separators (e.g. `"docs/readme.txt"` or `"empty_dir"`).
    pub rel_path: String,
    pub kind: SourceInputKind,
    pub entity_id: Option<EntityIdentity>,
}

/// Reason an input item was excluded from `CreatePlan` (`INTERFACES.md §4.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionReason {
    SymlinkNotSupported,
    InvalidPath,
    DuplicatePath,
}

impl ExclusionReason {
    pub const fn code_str(self) -> &'static str {
        match self {
            Self::SymlinkNotSupported => "SYMLINK_NOT_SUPPORTED",
            Self::InvalidPath => "INVALID_PATH",
            Self::DuplicatePath => "DUPLICATE_PATH",
        }
    }
}

/// Non-silently excluded source item recorded in `CreatePlan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedItem {
    pub rel_path: String,
    pub reason: ExclusionReason,
}

/// Internal planned manifest entry + reopenable source handle for Pass 2.
pub(crate) struct PlannedObject {
    pub entry: ManifestEntry,
    pub data: Option<Arc<dyn ReopenableDataSource>>,
}

/// Validated two-pass creation plan produced by `plan_create`.
pub struct CreatePlan {
    pub(crate) budget: Budget,
    pub(crate) options: CreateOptions,
    pub(crate) target_entity_id: Option<EntityIdentity>,
    pub(crate) source_entity_ids: HashSet<EntityIdentity>,
    pub(crate) objects: Vec<PlannedObject>,
    pub excluded_items: Vec<ExcludedItem>,
    pub estimated_header_bytes: u32,
    pub estimated_manifest_ciphertext_bytes: u64,
    pub estimated_payload_region_bytes: u64,
    pub estimated_archive_bytes: u64,
    pub estimated_temp_bytes: u64,
    pub readback_supported: bool,
    pub dir_count: u32,
    pub file_count: u32,
    pub thumbnail_count: u32,
}

/// Credentials supplied to `create` (`INTERFACES.md §4.3`).
pub struct CreateCredentials {
    /// Raw UTF-8 passphrase (`1..=4_096` bytes; NO trimming, NO normalization).
    pub passphrase: Zeroizing<Vec<u8>>,
    pub kdf_profile: KdfProfile,
    pub enable_recovery_key: bool,
}

/// Post-write verification status (`INTERFACES.md §4.3`, `TV-S04-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Target was independently reopened and passed full `verify_all` before commit.
    VerifiedAll,
    /// Target does not support readback; written without post-write independent verification.
    WriteUnverified,
}

impl VerificationStatus {
    pub const fn status_code(self) -> Option<ApateErrorCode> {
        match self {
            Self::VerifiedAll => None,
            Self::WriteUnverified => Some(ApateErrorCode::WriteUnverified),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifiedAll => "VERIFIED_ALL",
            Self::WriteUnverified => "WRITE_UNVERIFIED",
        }
    }
}

/// Output of `create` (`INTERFACES.md §4.3`).
pub struct CreateResult {
    pub snapshot_id: [u8; SNAPSHOT_ID_LEN],
    pub archive_total_len: u64,
    pub dir_count: u32,
    pub file_count: u32,
    pub thumbnail_count: u32,
    pub verification_status: VerificationStatus,
    pub verify_report: Option<VerifyAllReport>,
    /// Returned ONCE if `enable_recovery_key == true`; never written to archive or logs.
    pub recovery_key: Option<RecoveryKeyFormatted>,
}

/// Pass 1: scans inputs, blocks symlinks & same-source overwrites, computes exact Pass-1 lengths
/// and SHA-256 digests, and produces a validated `CreatePlan` (`INTERFACES.md §4.2`).
pub fn plan_create(
    sources: &[SourceInput],
    appearance: &AppearanceSpec,
    target_caps: &TargetCapabilities,
    options: &CreateOptions,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<CreatePlan, ApateError> {
    // Entry first check: CancelToken (0 reads, `P1-05-CANCEL-01`).
    cancel.check()?;
    budget.validate()?;

    let AppearanceSpec::StandaloneApate = appearance;

    // Validate chunk_size (`INTERFACES.md §4.3`).
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&options.chunk_size)
        || !options.chunk_size.is_power_of_two()
    {
        return Err(ApateError::invalid_argument(
            "invalid_create_chunk_size",
            "chunk_size must be a power of two within 16 KiB..=4 MiB",
        )
        .with_detail_u64(options.chunk_size as u64));
    }
    if options.chunk_size > budget.max_chunk_size {
        return Err(ApateError::resource_limit(
            "create_chunk_size_exceeds_budget",
            "requested chunk_size exceeds budget max_chunk_size",
            Some(options.chunk_size as u64),
        ));
    }
    if options.kdf_profile.m_cost_kib() > budget.max_kdf_mem_kib {
        return Err(ApateError::resource_limit(
            "create_kdf_mem_exceeds_budget",
            "selected KDF profile memory exceeds budget max_kdf_mem_kib",
            Some(options.kdf_profile.m_cost_kib() as u64),
        ));
    }

    // Pre-scan budget checks BEFORE touching any source stream (`P1-06-IO-02`):
    // Known fixed public header + key slots size (236 B or 316 B) and minimum manifest size (88 B).
    let estimated_header_bytes = if options.enable_recovery_key {
        HEADER_TOTAL_LEN_2_SLOTS
    } else {
        HEADER_TOTAL_LEN_1_SLOT
    };
    if estimated_header_bytes > budget.max_header_bytes {
        return Err(ApateError::resource_limit(
            "create_header_exceeds_budget",
            "archive header exceeds budget max_header_bytes",
            Some(estimated_header_bytes as u64),
        ));
    }
    if MANIFEST_MIN_CIPHERTEXT_LEN > budget.max_manifest_bytes {
        return Err(ApateError::resource_limit(
            "create_manifest_exceeds_budget",
            "minimum encrypted manifest size exceeds budget max_manifest_bytes",
            Some(MANIFEST_MIN_CIPHERTEXT_LEN),
        ));
    }

    let mut source_entity_ids: HashSet<EntityIdentity> = HashSet::new();
    let mut excluded_items: Vec<ExcludedItem> = Vec::new();

    // Check SameSourceTarget across all inputs BEFORE doing work.
    for src in sources {
        if let Some(ref eid) = src.entity_id {
            if target_caps.target_entity_id.as_ref() == Some(eid) {
                return Err(ApateError::same_source_target(
                    "plan_create_same_source_target",
                    "output target resolves to the same entity as an input source",
                ));
            }
            source_entity_ids.insert(eid.clone());
        }
        if let SourceInputKind::File {
            ref data,
            ref thumbnail,
            ..
        } = src.kind
        {
            if let Some(eid) = data.entity_id() {
                if target_caps.target_entity_id.as_ref() == Some(&eid) {
                    return Err(ApateError::same_source_target(
                        "plan_create_same_source_target",
                        "output target resolves to the same entity as a file data source",
                    ));
                }
                source_entity_ids.insert(eid);
            }
            if let Some(ref thumb) = thumbnail {
                if let Some(eid) = thumb.data.entity_id() {
                    if target_caps.target_entity_id.as_ref() == Some(&eid) {
                        return Err(ApateError::same_source_target(
                            "plan_create_same_source_target",
                            "output target resolves to the same entity as a thumbnail data source",
                        ));
                    }
                    source_entity_ids.insert(eid);
                }
            }
        }
    }

    // Collect valid DIR and FILE nodes; explicitly record symlinks in excluded_items.
    struct ValidatedDir {
        rel_path: String,
        segments: Vec<String>,
    }
    struct ValidatedFile<'a> {
        rel_path: String,
        segments: Vec<String>,
        data: Arc<dyn ReopenableDataSource>,
        mime: String,
        mtime_unix_ms: Option<i64>,
        capture_unix_ms: Option<i64>,
        thumbnail: Option<&'a ThumbnailInput>,
    }

    let mut dir_paths: HashMap<String, ValidatedDir> = HashMap::new();
    let mut files: Vec<ValidatedFile<'_>> = Vec::new();
    let mut seen_file_paths: HashSet<String> = HashSet::new();

    for src in sources {
        cancel.check()?;
        if matches!(src.kind, SourceInputKind::Symlink) {
            excluded_items.push(ExcludedItem {
                rel_path: src.rel_path.clone(),
                reason: ExclusionReason::SymlinkNotSupported,
            });
            continue;
        }

        // Validate canonical relative path segments (`SPEC.md §6.3`).
        let segments = parse_and_validate_rel_path(&src.rel_path, budget.max_dir_depth)?;
        let norm_rel = segments.join("/");

        // Ensure all ancestor DIRs exist implicitly in dir_paths.
        for depth in 1..segments.len() {
            let ancestor_segs = segments[..depth].to_vec();
            let ancestor_path = ancestor_segs.join("/");
            if seen_file_paths.contains(&ancestor_path) {
                return Err(ApateError::invalid_path(
                    "file_dir_path_collision",
                    "a file path collides with an ancestor directory path",
                ));
            }
            dir_paths.entry(ancestor_path.clone()).or_insert(ValidatedDir {
                rel_path: ancestor_path,
                segments: ancestor_segs,
            });
        }

        match src.kind {
            SourceInputKind::Dir => {
                if seen_file_paths.contains(&norm_rel) {
                    return Err(ApateError::invalid_path(
                        "file_dir_path_collision",
                        "directory path collides with a file path",
                    ));
                }
                dir_paths.entry(norm_rel.clone()).or_insert(ValidatedDir {
                    rel_path: norm_rel,
                    segments,
                });
            }
            SourceInputKind::File {
                ref data,
                ref mime,
                mtime_unix_ms,
                capture_unix_ms,
                ref thumbnail,
            } => {
                if dir_paths.contains_key(&norm_rel) || !seen_file_paths.insert(norm_rel.clone()) {
                    return Err(ApateError::invalid_path(
                        "duplicate_input_path",
                        "duplicate input path in create sources",
                    ));
                }
                let mime_str = match mime {
                    Some(m) if !m.is_empty() => {
                        if !is_valid_mime_bytes(m.as_bytes()) {
                            return Err(ApateError::invalid_argument(
                                "invalid_mime_string",
                                "MIME string violates strict lowercase type/subtype rules",
                            ));
                        }
                        m.clone()
                    }
                    _ => String::new(),
                };
                if let Some(ref thumb) = thumbnail {
                    if let Some(ref tm) = thumb.mime {
                        if !tm.is_empty() && !is_valid_mime_bytes(tm.as_bytes()) {
                            return Err(ApateError::invalid_argument(
                                "invalid_thumbnail_mime",
                                "thumbnail MIME string violates strict lowercase type/subtype rules",
                            ));
                        }
                    }
                }
                files.push(ValidatedFile {
                    rel_path: norm_rel,
                    segments,
                    data: data.clone(),
                    mime: mime_str,
                    mtime_unix_ms,
                    capture_unix_ms,
                    thumbnail: thumbnail.as_ref(),
                });
            }
            SourceInputKind::Symlink => unreachable!(),
        }
    }

    // Sort dirs by (depth, rel_path) and files by (rel_path) for deterministic object_id assignment.
    let mut sorted_dirs: Vec<ValidatedDir> = dir_paths.into_values().collect();
    sorted_dirs.sort_by(|a, b| {
        a.segments
            .len()
            .cmp(&b.segments.len())
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let thumbnail_count = files.iter().filter(|f| f.thumbnail.is_some()).count();
    let total_entries = sorted_dirs
        .len()
        .checked_add(files.len())
        .and_then(|v| v.checked_add(thumbnail_count))
        .ok_or_else(|| {
            ApateError::resource_limit("entry_count_overflow", "entry count overflow", None)
        })?;
    if total_entries > MAX_MANIFEST_ENTRIES as usize
        || total_entries > budget.max_manifest_entries as usize
    {
        return Err(ApateError::resource_limit(
            "create_entry_count_exceeds_budget",
            "total entry count exceeds budget max_manifest_entries",
            Some(total_entries as u64),
        ));
    }

    // Pre-scan EXACT manifest encoded length check BEFORE allocating `scan_buf` or opening ANY
    // file/thumbnail stream (`P1-06-R2-IO-03`): every entry's manifest byte length depends only
    // on already-known metadata (fixed 104 B + name + MIME + 48 B header + 40 B AEAD overhead).
    let mut known_manifest_plain_len: u64 = MANIFEST_HEADER_LEN as u64;
    for d in &sorted_dirs {
        let name_len = d.segments.last().map(|s| s.len()).unwrap_or(0) as u64;
        let entry_len = (MANIFEST_ENTRY_FIXED_LEN as u64)
            .checked_add(name_len)
            .ok_or_else(|| {
                ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
            })?;
        known_manifest_plain_len = known_manifest_plain_len
            .checked_add(entry_len)
            .ok_or_else(|| {
                ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
            })?;
    }
    for f in &files {
        let name_len = f.segments.last().map(|s| s.len()).unwrap_or(0) as u64;
        let entry_len = (MANIFEST_ENTRY_FIXED_LEN as u64)
            .checked_add(name_len)
            .and_then(|v| v.checked_add(f.mime.len() as u64))
            .ok_or_else(|| {
                ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
            })?;
        known_manifest_plain_len = known_manifest_plain_len
            .checked_add(entry_len)
            .ok_or_else(|| {
                ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
            })?;
        if let Some(thumb) = f.thumbnail {
            let thumb_mime_len = thumb.mime.as_deref().map(str::len).unwrap_or(0) as u64;
            let thumb_entry_len = (MANIFEST_ENTRY_FIXED_LEN as u64)
                .checked_add(thumb_mime_len)
                .ok_or_else(|| {
                    ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
                })?;
            known_manifest_plain_len = known_manifest_plain_len
                .checked_add(thumb_entry_len)
                .ok_or_else(|| {
                    ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
                })?;
        }
    }
    let known_manifest_ciphertext_bytes = known_manifest_plain_len
        .checked_add((AEAD_NONCE_LEN + AEAD_TAG_LEN) as u64)
        .ok_or_else(|| {
            ApateError::resource_limit("manifest_ct_overflow", "manifest size overflow", None)
        })?;
    if known_manifest_ciphertext_bytes > MAX_MANIFEST_CIPHERTEXT_BYTES
        || known_manifest_ciphertext_bytes > budget.max_manifest_bytes
    {
        return Err(ApateError::resource_limit(
            "create_manifest_exceeds_budget",
            "estimated encrypted manifest exceeds budget max_manifest_bytes",
            Some(known_manifest_ciphertext_bytes),
        ));
    }

    // Assign deterministic ascending object_ids.
    // Assign DIRs first, then FILEs (and each FILE's optional THUMBNAIL right after it).
    let mut next_id: u64 = 1;
    let mut dir_id_map: HashMap<String, u64> = HashMap::with_capacity(sorted_dirs.len());
    let mut manifest_plain_len: u64 = MANIFEST_HEADER_LEN as u64;

    struct PendingItem {
        object_id: u64,
        parent_id: u64,
        kind: EntryKind,
        name: String,
        mime: String,
        mtime_unix_ms: Option<i64>,
        capture_unix_ms: Option<i64>,
        thumbnail_object_id: u64,
        plain_len: u64,
        encoded_len: u64,
        content_sha256: [u8; 32],
        data: Option<Arc<dyn ReopenableDataSource>>,
    }

    let mut pending: Vec<PendingItem> = Vec::with_capacity(total_entries);
    // Allocate scanning buffer ONLY after exact manifest budget check passes and only when files exist!
    let mut scan_buf = if files.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        Zeroizing::new(vec![0u8; options.chunk_size as usize])
    };

    for d in &sorted_dirs {
        let oid = next_id;
        next_id += 1;
        let parent_id = if d.segments.len() == 1 {
            0
        } else {
            let parent_path = d.segments[..d.segments.len() - 1].join("/");
            dir_id_map[&parent_path]
        };
        let name = d.segments.last().unwrap().clone();
        dir_id_map.insert(d.rel_path.clone(), oid);
        manifest_plain_len = manifest_plain_len
            .checked_add((MANIFEST_ENTRY_FIXED_LEN + name.len()) as u64)
            .ok_or_else(|| ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None))?;
        pending.push(PendingItem {
            object_id: oid,
            parent_id,
            kind: EntryKind::Dir,
            name,
            mime: String::new(),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail_object_id: 0,
            plain_len: 0,
            encoded_len: 0,
            content_sha256: [0u8; 32],
            data: None,
        });
    }

    for f in &files {
        cancel.check()?;
        let file_oid = next_id;
        next_id += 1;
        let thumb_oid = if f.thumbnail.is_some() {
            let tid = next_id;
            next_id += 1;
            tid
        } else {
            0
        };
        let parent_id = if f.segments.len() == 1 {
            0
        } else {
            let parent_path = f.segments[..f.segments.len() - 1].join("/");
            dir_id_map[&parent_path]
        };
        let name = f.segments.last().unwrap().clone();

        // Pass 1 stream read for FILE.
        let (file_len, file_sha256) = scan_stream_len_and_sha256(
            f.data.as_ref(),
            &mut scan_buf,
            None,
            cancel,
        )?;
        let file_encoded_len = object_encoded_len(file_len, options.chunk_size)?;

        manifest_plain_len = manifest_plain_len
            .checked_add((MANIFEST_ENTRY_FIXED_LEN + name.len() + f.mime.len()) as u64)
            .ok_or_else(|| ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None))?;

        pending.push(PendingItem {
            object_id: file_oid,
            parent_id,
            kind: EntryKind::File,
            name,
            mime: f.mime.clone(),
            mtime_unix_ms: f.mtime_unix_ms,
            capture_unix_ms: f.capture_unix_ms,
            thumbnail_object_id: thumb_oid,
            plain_len: file_len,
            encoded_len: file_encoded_len,
            content_sha256: file_sha256,
            data: Some(f.data.clone()),
        });

        if let Some(thumb) = f.thumbnail {
            let thumb_mime = thumb.mime.clone().unwrap_or_default();
            // Pass 1 stream read for THUMBNAIL with immediate budget enforcement (`INTERFACES.md §4.2`).
            let max_thumb = (MAX_THUMBNAIL_BYTES.min(budget.max_thumbnail_bytes)) as u64;
            let (thumb_len, thumb_sha256) = scan_stream_len_and_sha256(
                thumb.data.as_ref(),
                &mut scan_buf,
                Some(max_thumb),
                cancel,
            )?;
            if thumb_len == 0 {
                return Err(ApateError::invalid_argument(
                    "empty_thumbnail",
                    "thumbnail must be at least 1 byte",
                )
                .with_object_id(thumb_oid));
            }
            let thumb_encoded_len = object_encoded_len(thumb_len, options.chunk_size)?;

            manifest_plain_len = manifest_plain_len
                .checked_add((MANIFEST_ENTRY_FIXED_LEN + thumb_mime.len()) as u64)
                .ok_or_else(|| {
                    ApateError::resource_limit("manifest_size_overflow", "manifest overflow", None)
                })?;

            pending.push(PendingItem {
                object_id: thumb_oid,
                parent_id: file_oid,
                kind: EntryKind::Thumbnail,
                name: String::new(),
                mime: thumb_mime,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail_object_id: 0,
                plain_len: thumb_len,
                encoded_len: thumb_encoded_len,
                content_sha256: thumb_sha256,
                data: Some(thumb.data.clone()),
            });
        }
    }

    let estimated_manifest_ciphertext_bytes = manifest_plain_len
        .checked_add((AEAD_NONCE_LEN + AEAD_TAG_LEN) as u64)
        .ok_or_else(|| ApateError::resource_limit("manifest_ct_overflow", "manifest size overflow", None))?;
    debug_assert_eq!(
        estimated_manifest_ciphertext_bytes,
        known_manifest_ciphertext_bytes
    );
    if estimated_manifest_ciphertext_bytes > MAX_MANIFEST_CIPHERTEXT_BYTES
        || estimated_manifest_ciphertext_bytes > budget.max_manifest_bytes
    {
        return Err(ApateError::resource_limit(
            "create_manifest_exceeds_budget",
            "encrypted manifest size exceeds budget",
            Some(estimated_manifest_ciphertext_bytes),
        ));
    }

    let payload_region_offset = (estimated_header_bytes as u64)
        .checked_add(estimated_manifest_ciphertext_bytes)
        .ok_or_else(|| ApateError::resource_limit("payload_offset_overflow", "payload offset overflow", None))?;

    // Assign exact contiguous payload_offsets.
    let mut cur_payload_offset = payload_region_offset;
    let mut payload_region_len: u64 = 0;
    let mut objects: Vec<PlannedObject> = Vec::with_capacity(pending.len());

    for item in pending {
        let (p_off, p_enc) = if matches!(item.kind, EntryKind::File | EntryKind::Thumbnail) {
            let off = cur_payload_offset;
            cur_payload_offset = cur_payload_offset.checked_add(item.encoded_len).ok_or_else(|| {
                ApateError::resource_limit("payload_region_overflow", "payload region overflow", None)
            })?;
            payload_region_len = payload_region_len.checked_add(item.encoded_len).ok_or_else(|| {
                ApateError::resource_limit("payload_len_overflow", "payload region length overflow", None)
            })?;
            (off, item.encoded_len)
        } else {
            (0, 0)
        };

        let entry = ManifestEntry::new_checked(
            item.object_id,
            item.parent_id,
            item.kind,
            item.plain_len,
            p_off,
            p_enc,
            item.thumbnail_object_id,
            item.mtime_unix_ms,
            item.capture_unix_ms,
            item.content_sha256,
            item.name,
            item.mime,
        );
        objects.push(PlannedObject {
            entry,
            data: item.data,
        });
    }

    let estimated_archive_bytes = payload_region_offset
        .checked_add(payload_region_len)
        .ok_or_else(|| ApateError::resource_limit("archive_size_overflow", "archive size overflow", None))?;
    if estimated_archive_bytes > MAX_ARCHIVE_TOTAL_LEN {
        return Err(ApateError::resource_limit(
            "archive_exceeds_1tib",
            "archive total size exceeds 1 TiB normative ceiling",
            Some(estimated_archive_bytes),
        ));
    }

    Ok(CreatePlan {
        budget: budget.clone(),
        options: options.clone(),
        target_entity_id: target_caps.target_entity_id.clone(),
        source_entity_ids,
        objects,
        excluded_items,
        estimated_header_bytes,
        estimated_manifest_ciphertext_bytes,
        estimated_payload_region_bytes: payload_region_len,
        estimated_archive_bytes,
        estimated_temp_bytes: estimated_archive_bytes,
        readback_supported: target_caps.supports_readback,
        dir_count: sorted_dirs.len() as u32,
        file_count: files.len() as u32,
        thumbnail_count: thumbnail_count as u32,
    })
}

/// Pass 2 (production): writes a new Safe V2 snapshot using exclusively OS CSPRNG (`getrandom`)
/// and performs mandatory independent reopen verification when supported (`INTERFACES.md §4.3`).
pub fn create(
    plan: &CreatePlan,
    creds: &CreateCredentials,
    appearance: &AppearanceSpec,
    target: &mut dyn ArchiveTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<CreateResult, ApateError> {
    // Entry first check: CancelToken BEFORE any RNG, KDF, read, or write (`P1-05-CANCEL-01`).
    cancel.check()?;
    validate_create_preconditions(plan, creds, appearance, target)?;
    let materials = generate_production_materials(creds.enable_recovery_key)?;
    create_with_materials(plan, creds, target, progress, cancel, materials)
}

/// Pass 2 (test / Stage B vector generation ONLY): writes a Safe V2 snapshot using caller-provided
/// deterministic non-zero cryptographic materials. Physically excluded from default builds and `apate-cli`.
#[cfg(any(test, feature = "test-deterministic-rng"))]
pub fn create_with_deterministic_materials(
    plan: &CreatePlan,
    creds: &CreateCredentials,
    appearance: &AppearanceSpec,
    materials: DeterministicCryptoMaterials,
    target: &mut dyn ArchiveTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<CreateResult, ApateError> {
    cancel.check()?;
    validate_create_preconditions(plan, creds, appearance, target)?;
    let internal = materials.into_internal(creds.enable_recovery_key)?;
    create_with_materials(plan, creds, target, progress, cancel, internal)
}

fn validate_create_preconditions(
    plan: &CreatePlan,
    creds: &CreateCredentials,
    appearance: &AppearanceSpec,
    target: &dyn ArchiveTargetSink,
) -> Result<(), ApateError> {
    let AppearanceSpec::StandaloneApate = appearance;

    // Block SameSourceTarget BEFORE writing a single byte.
    if let Some(target_eid) = target.entity_id().or_else(|| plan.target_entity_id.clone()) {
        if plan.source_entity_ids.contains(&target_eid) {
            return Err(ApateError::same_source_target(
                "create_same_source_target",
                "archive target resolves to the same entity as an input source",
            ));
        }
    }

    if creds.passphrase.is_empty() {
        return Err(ApateError::invalid_argument(
            "create_empty_passphrase",
            "passphrase must not be empty when creating an archive",
        ));
    }
    if creds.passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(ApateError::resource_limit(
            "passphrase_too_long",
            "passphrase exceeds maximum byte length (4,096 bytes)",
            Some(creds.passphrase.len() as u64),
        ));
    }
    if creds.enable_recovery_key != plan.options.enable_recovery_key {
        return Err(ApateError::invalid_argument(
            "create_recovery_option_mismatch",
            "credentials enable_recovery_key does not match CreatePlan",
        ));
    }
    if creds.kdf_profile != plan.options.kdf_profile {
        return Err(ApateError::invalid_argument(
            "create_kdf_profile_mismatch",
            "credentials kdf_profile does not match CreatePlan",
        ));
    }
    if creds.kdf_profile.m_cost_kib() > plan.budget.max_kdf_mem_kib {
        return Err(ApateError::resource_limit(
            "kdf_mem_budget_exceeded",
            "selected KDF profile memory exceeds budget max_kdf_mem_kib",
            Some(creds.kdf_profile.m_cost_kib() as u64),
        ));
    }
    Ok(())
}

fn create_with_materials(
    plan: &CreatePlan,
    creds: &CreateCredentials,
    target: &mut dyn ArchiveTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
    materials: SnapshotCryptoMaterials,
) -> Result<CreateResult, ApateError> {
    cancel.check()?;

    let recovery_slot_input = match (materials.wrap_nonce_rec, materials.recovery_key.as_ref()) {
        (Some(wn), Some(rk)) => Some((wn, &**rk)),
        _ => None,
    };
    let formatted_recovery_key = materials
        .recovery_key
        .as_ref()
        .map(|rk| format_recovery_key(rk));

    // Build header + wrap DEK in slot(s) + compute header_sha256.
    let (public_header, full_header_bytes) = PublicHeader::build_for_create(
        materials.snapshot_id,
        plan.options.chunk_size,
        plan.estimated_manifest_ciphertext_bytes,
        plan.estimated_payload_region_bytes,
        materials.required_features,
        materials.optional_features,
        creds.kdf_profile,
        materials.kdf_salt,
        materials.wrap_nonce_pass,
        &creds.passphrase,
        recovery_slot_input,
        &materials.dek,
        plan.budget.max_kdf_mem_kib,
    )?;

    // Encode deterministic LE manifest and encrypt it.
    let entries: Vec<ManifestEntry> = plan.objects.iter().map(|o| o.entry.clone()).collect();
    let manifest_plain = encode_manifest_plain(
        plan.options.created_unix_ms,
        public_header.payload_region_offset(),
        public_header.payload_region_len(),
        public_header.archive_total_len(),
        &entries,
    );
    let manifest_key = derive_manifest_key(&materials.dek, public_header.snapshot_id())?;
    let manifest_envelope = seal_manifest_envelope(
        &manifest_key,
        &materials.manifest_nonce,
        public_header.header_sha256(),
        manifest_plain,
    )?;
    drop(manifest_key);

    debug_assert_eq!(
        manifest_envelope.len() as u64,
        public_header.manifest_ciphertext_len()
    );

    // Helper closure to abort & cleanup target on ANY error once writing begins.
    let abort_err = |target: &mut dyn ArchiveTargetSink, err: ApateError| -> ApateError {
        let cleanup = target.abort_and_cleanup();
        err.with_cleanup(cleanup)
    };

    // Write Header + Key Slots + Encrypted Manifest sequentially.
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.write_all(&full_header_bytes) {
        return Err(abort_err(target, e));
    }
    if let Err(e) = target.write_all(&manifest_envelope) {
        return Err(abort_err(target, e));
    }

    // Stream Pass 2 payload encryption for every FILE and THUMBNAIL in exact offset order.
    let chunk_size = public_header.chunk_size();
    let mut chunk_buf = Zeroizing::new(vec![0u8; (chunk_size as usize) + AEAD_TAG_LEN]);
    let mut bytes_done: u64 = 0;
    let total_plain_bytes: u64 = plan
        .objects
        .iter()
        .filter(|o| matches!(o.entry.kind(), EntryKind::File | EntryKind::Thumbnail))
        .map(|o| o.entry.plain_len())
        .sum();
    let items_total = plan.file_count.saturating_add(plan.thumbnail_count);
    let mut items_done: u32 = 0;

    for obj in &plan.objects {
        if obj.entry.kind() == EntryKind::Dir {
            continue;
        }
        if let Err(e) = cancel.check() {
            return Err(abort_err(target, e));
        }

        let oid = obj.entry.object_id();
        let expected_len = obj.entry.plain_len();
        let data_src = obj.data.as_ref().expect("FILE/THUMBNAIL must have data source");
        let mut reader = match data_src.open_stream() {
            Ok(r) => r,
            Err(e) => return Err(abort_err(target, e.with_object_id(oid))),
        };

        let ctx = match derive_object_stream_context(&materials.dek, public_header.snapshot_id(), oid)
        {
            Ok(c) => c,
            Err(e) => return Err(abort_err(target, e)),
        };

        if expected_len == 0 {
            // Verify empty source has NOT grown since Pass 1 (`SOURCE_CHANGED(12)`).
            let mut probe = [0u8; 1];
            loop {
                match reader.read(&mut probe) {
                    Ok(0) => break,
                    Ok(_) => {
                        return Err(abort_err(
                            target,
                            ApateError::source_changed(
                                "source_grew_from_empty",
                                "source file changed from empty to non-empty during creation",
                                Some(oid),
                            ),
                        ));
                    }
                    Err(ref io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(io_err) => {
                        return Err(abort_err(
                            target,
                            ApateError::from_io_error(&io_err, "source_read_failed")
                                .with_object_id(oid),
                        ));
                    }
                }
            }

            // Seal 16-byte `is_final = 1` empty-file final record (`P1-05-AEAD-01`).
            if let Err(e) = seal_chunk_in_place(
                &ctx,
                &public_header,
                oid,
                0,
                true,
                0,
                &mut chunk_buf[..AEAD_TAG_LEN],
            ) {
                return Err(abort_err(target, e));
            }
            if let Err(e) = target.write_all(&chunk_buf[..AEAD_TAG_LEN]) {
                return Err(abort_err(target, e));
            }
            items_done = items_done.saturating_add(1);
            progress.on_progress(ProgressEvent {
                bytes_done,
                bytes_total: total_plain_bytes,
                items_done,
                items_total,
                current_object_id: Some(oid),
            });
            // Check cancel right after writing empty-file final record & progress (`P1-06-CANCEL-01`).
            if let Err(e) = cancel.check() {
                return Err(abort_err(target, e));
            }
            continue;
        }

        let total_chunks = match object_chunk_count(expected_len, chunk_size) {
            Ok(c) => c,
            Err(e) => return Err(abort_err(target, e)),
        };
        let mut pass2_hasher = Sha256::new();

        for ci in 0..total_chunks {
            if let Err(e) = cancel.check() {
                return Err(abort_err(target, e));
            }
            let (expected_chunk_len, is_final) =
                match chunk_plain_len_and_final(expected_len, chunk_size, ci, total_chunks) {
                    Ok(v) => v,
                    Err(e) => return Err(abort_err(target, e)),
                };
            let plain_usize = expected_chunk_len as usize;

            // Read exact chunk bytes; early EOF means source shrank (`SOURCE_CHANGED(12)`).
            let mut filled = 0usize;
            while filled < plain_usize {
                match reader.read(&mut chunk_buf[filled..plain_usize]) {
                    Ok(0) => {
                        chunk_buf[..plain_usize].zeroize();
                        return Err(abort_err(
                            target,
                            ApateError::source_changed(
                                "source_shrank_during_create",
                                "source file shrank between pass 1 and pass 2",
                                Some(oid),
                            ),
                        ));
                    }
                    Ok(n) => filled += n,
                    Err(ref io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(io_err) => {
                        chunk_buf[..plain_usize].zeroize();
                        return Err(abort_err(
                            target,
                            ApateError::from_io_error(&io_err, "source_read_failed")
                                .with_object_id(oid),
                        ));
                    }
                }
            }

            pass2_hasher.update(&chunk_buf[..plain_usize]);

            let cipher_len = plain_usize + AEAD_TAG_LEN;
            if let Err(e) = seal_chunk_in_place(
                &ctx,
                &public_header,
                oid,
                ci,
                is_final,
                expected_len,
                &mut chunk_buf[..cipher_len],
            ) {
                chunk_buf[..cipher_len].zeroize();
                return Err(abort_err(target, e));
            }

            if let Err(e) = target.write_all(&chunk_buf[..cipher_len]) {
                chunk_buf[..cipher_len].zeroize();
                return Err(abort_err(target, e));
            }
            chunk_buf[..cipher_len].zeroize();

            bytes_done = bytes_done.saturating_add(expected_chunk_len as u64);
            progress.on_progress(ProgressEvent {
                bytes_done,
                bytes_total: total_plain_bytes,
                items_done,
                items_total,
                current_object_id: Some(oid),
            });

            // Re-check cancel right after chunk write & progress callback (`P1-06-CANCEL-01`).
            if let Err(e) = cancel.check() {
                return Err(abort_err(target, e));
            }
        }

        // Check for trailing extra bytes (source grew since Pass 1 -> `SOURCE_CHANGED(12)`).
        let mut extra = [0u8; 1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(abort_err(
                        target,
                        ApateError::source_changed(
                            "source_grew_during_create",
                            "source file grew between pass 1 and pass 2",
                            Some(oid),
                        ),
                    ));
                }
                Err(ref io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(io_err) => {
                    return Err(abort_err(
                        target,
                        ApateError::from_io_error(&io_err, "source_eof_check_failed")
                            .with_object_id(oid),
                    ));
                }
            }
        }

        // Check Pass 2 SHA-256 == Pass 1 SHA-256 (detects same-length in-place mutation!).
        let pass2_digest: [u8; 32] = pass2_hasher.finalize().into();
        if !bool::from(pass2_digest.ct_eq(obj.entry.content_sha256())) {
            return Err(abort_err(
                target,
                ApateError::source_changed(
                    "source_digest_changed_during_create",
                    "source file content changed between pass 1 and pass 2",
                    Some(oid),
                ),
            ));
        }

        items_done = items_done.saturating_add(1);
    }

    // Explicitly drop materials (zeroizing DEK and raw recovery_key) before reopen verify.
    let snapshot_id = *public_header.snapshot_id();
    let archive_total_len = public_header.archive_total_len();
    drop(materials);

    // Check cancel BEFORE flush (`P1-06-CANCEL-01`).
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    if let Err(e) = target.flush() {
        return Err(abort_err(target, e));
    }

    // Check cancel BEFORE finish (`P1-06-CANCEL-01`).
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    let reopened_opt = match target.finish() {
        Ok(opt) => opt,
        Err(e) => return Err(abort_err(target, e)),
    };

    // Check cancel right AFTER finish (`P1-06-CANCEL-01`).
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    // Mandatory post-write independent reopen verification when readback is supported!
    let (verification_status, verify_report) = if target.supports_readback() {
        if let Some(reopened) = reopened_opt {
            let report = match verify_all(
                reopened,
                UnlockCredential::Passphrase(creds.passphrase.clone()),
                &plan.budget,
                progress,
                cancel,
            ) {
                Ok(r) => r,
                Err(e) => return Err(abort_err(target, e)),
            };
            if report.status != VerifyStatus::VerifiedAll {
                return Err(abort_err(
                    target,
                    ApateError::corrupt(
                        "post_write_reopen_verify_failed",
                        "independent post-write verification detected archive mismatch",
                    ),
                ));
            }
            (VerificationStatus::VerifiedAll, Some(report))
        } else {
            (VerificationStatus::WriteUnverified, None)
        }
    } else {
        (VerificationStatus::WriteUnverified, None)
    };

    // Final cancel check right BEFORE commit (`P1-06-CANCEL-01`) — covers both readback & non-readback!
    if let Err(e) = cancel.check() {
        return Err(abort_err(target, e));
    }

    if let Err(e) = target.commit() {
        if e.cleanup.is_some() {
            return Err(e);
        }
        return Err(abort_err(target, e));
    }

    Ok(CreateResult {
        snapshot_id,
        archive_total_len,
        dir_count: plan.dir_count,
        file_count: plan.file_count,
        thumbnail_count: plan.thumbnail_count,
        verification_status,
        verify_report,
        recovery_key: formatted_recovery_key,
    })
}

fn parse_and_validate_rel_path(rel_path: &str, max_dir_depth: u16) -> Result<Vec<String>, ApateError> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(ApateError::invalid_path(
            "invalid_rel_path",
            "input path must be a non-empty relative path",
        ));
    }
    if rel_path.len() > MAX_REL_PATH_BYTES {
        return Err(ApateError::invalid_path(
            "rel_path_too_long",
            "input relative path exceeds 4,096 UTF-8 bytes",
        ));
    }
    let mut segments: Vec<String> = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() {
            return Err(ApateError::invalid_path(
                "empty_path_segment",
                "input path contains empty segment",
            ));
        }
        validate_entry_name(seg).map_err(|_| {
            ApateError::invalid_path(
                "invalid_path_segment",
                "input path segment contains forbidden characters or '..'",
            )
        })?;
        segments.push(seg.to_owned());
    }
    let depth = u16::try_from(segments.len()).unwrap_or(u16::MAX);
    if depth > MAX_DIR_DEPTH {
        return Err(ApateError::invalid_path(
            "path_depth_exceeds_hard_cap",
            "input path depth exceeds 64",
        ));
    }
    if depth > max_dir_depth {
        return Err(ApateError::resource_limit(
            "path_depth_exceeds_budget",
            "input path depth exceeds budget max_dir_depth",
            Some(depth as u64),
        ));
    }
    Ok(segments)
}

fn scan_stream_len_and_sha256(
    src: &dyn ReopenableDataSource,
    buf: &mut [u8],
    max_bytes: Option<u64>,
    cancel: &CancelToken,
) -> Result<(u64, [u8; 32]), ApateError> {
    let mut reader = src.open_stream()?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    loop {
        cancel.check()?;
        match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.checked_add(n as u64).ok_or_else(|| {
                    ApateError::resource_limit("source_len_overflow", "source file length overflow", None)
                })?;
                if let Some(limit) = max_bytes {
                    if total > limit {
                        return Err(ApateError::resource_limit(
                            "thumbnail_exceeds_budget",
                            "thumbnail exceeds maximum allowed byte budget",
                            Some(total),
                        ));
                    }
                }
                hasher.update(&buf[..n]);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ApateError::from_io_error(&e, "pass1_source_read_failed")),
        }
    }

    Ok((total, hasher.finalize().into()))
}
