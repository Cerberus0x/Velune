//! Deterministic 4-step export path sanitization (`plan_export`) and zero-leakage streaming `export`
//! (`SPEC.md §6.4`, `INTERFACES.md §4.7`, review refinement #4).
//!
//! 4-step deterministic sanitization pipeline per segment:
//! (a) Replace illegal / control characters with `_` + loop-strip trailing `.` and `' '`
//! (b) Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`,
//!     including multi-dot forms like `CON.a.b` and space-before-dot `CON .txt`) -> prefix `_`
//! (c) Sibling case-folding and Unicode canonical equivalence (NFC) collisions (including
//!     secondary collisions) -> append ` (id-<object_id>)` before extension until fixed point
//! (d) UTF-8 char-boundary safe segment & total-path truncation preserving extension and
//!     `object_id` disambiguation, re-checking (a)/(b)/(c) until fixed point!

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::budget::CancelToken;
use crate::chunk::{chunk_plain_len_and_final, object_chunk_count};
use crate::constants::*;
use crate::error::{ApateError, ApateErrorCode, CleanupReport};
use crate::io::{EntityIdentity, ExportTargetSink, ProgressEvent, ProgressSink};
use crate::manifest::EntryKind;
use crate::session::{DirOrFile, SessionHandle};

/// Strictly read-only target existence probe used by `plan_export_with_probe` (`P1-06-S03-01`).
///
/// Implementations MUST NOT create directories, create files, or modify any target file metadata.
pub trait ExistingTargetProbe {
    /// Returns true if a file, directory, or symlink (including dangling symlink) already exists
    /// at `target_rel_path` under the export destination root.
    fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError>;

    /// Strictly read-only validation for a directory export item (`DirOrFile::Dir`).
    ///
    /// Implementations should reject existing symlinks (including dangling symlinks) or
    /// non-directory entries along `target_rel_path` with `INVALID_PATH(15)` while allowing
    /// missing or real directories without creating or modifying anything (`P1-06-R2-CARBON-BLK-02`).
    fn check_dir_readonly(&self, _target_rel_path: &str) -> Result<(), ApateError> {
        Ok(())
    }

    /// Optional entity identity for same-source-target blocking during preview.
    fn target_entity_id(&self, _target_rel_path: &str) -> Option<EntityIdentity> {
        None
    }
}

/// No-op read-only probe reporting that no target files currently exist.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopExistingTargetProbe;

impl ExistingTargetProbe for NoopExistingTargetProbe {
    fn exists_readonly(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(false)
    }
}

/// Planned action for an export item (`P1-06-S03-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannedItemAction {
    Create,
    SkipExisting,
    RenameExisting,
    FailExistingConflict,
}

impl PlannedItemAction {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::SkipExisting => "SKIP_EXISTING",
            Self::RenameExisting => "RENAME_EXISTING",
            Self::FailExistingConflict => "FAIL_EXISTING_CONFLICT",
        }
    }
}

/// Existing destination conflict discovered during read-only export preview (`P1-06-S03-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingConflict {
    pub object_id: u64,
    pub original_rel_path: String,
    pub conflicted_rel_path: String,
    pub resolved_rel_path: Option<String>,
    pub action: PlannedItemAction,
}

/// Target filesystem naming & length constraints for `plan_export`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetFsProfile {
    pub name: &'static str,
    pub forbid_windows_chars: bool,
    pub forbid_colon: bool,
    pub forbid_trailing_dot_space: bool,
    pub forbid_windows_reserved: bool,
    pub case_insensitive: bool,
    pub unicode_canon_equiv: bool,
    pub max_segment_bytes: usize,
    pub max_path_bytes: usize,
}

impl TargetFsProfile {
    /// Strict Windows / FAT / cross-platform profile (240 B relative path budget inside 260-char MAX_PATH).
    pub const fn windows() -> Self {
        Self {
            name: "windows",
            forbid_windows_chars: true,
            forbid_colon: true,
            forbid_trailing_dot_space: true,
            forbid_windows_reserved: true,
            case_insensitive: true,
            unicode_canon_equiv: true,
            max_segment_bytes: 255,
            max_path_bytes: 240,
        }
    }

    /// macOS APFS/HFS+ profile (case-insensitive & NFC/NFD canonical equivalence, `:` forbidden).
    pub const fn macos() -> Self {
        Self {
            name: "macos",
            forbid_windows_chars: false,
            forbid_colon: true,
            forbid_trailing_dot_space: false,
            forbid_windows_reserved: false,
            case_insensitive: true,
            unicode_canon_equiv: true,
            max_segment_bytes: 255,
            max_path_bytes: 1024,
        }
    }

    /// Android SAF / FUSE profile (FAT/Windows-safe characters & reserved names, case-insensitive, NFC/NFD).
    pub const fn android_saf() -> Self {
        Self {
            name: "android-saf",
            forbid_windows_chars: true,
            forbid_colon: true,
            forbid_trailing_dot_space: true,
            forbid_windows_reserved: true,
            case_insensitive: true,
            unicode_canon_equiv: true,
            max_segment_bytes: 255,
            max_path_bytes: 1024,
        }
    }

    /// Linux POSIX profile (strictly preserves case and UTF-8 bytes, 255 B segment / 4096 B path).
    pub const fn linux() -> Self {
        Self {
            name: "linux",
            forbid_windows_chars: false,
            forbid_colon: false,
            forbid_trailing_dot_space: false,
            forbid_windows_reserved: false,
            case_insensitive: false,
            unicode_canon_equiv: false,
            max_segment_bytes: 255,
            max_path_bytes: 4096,
        }
    }

    /// Maximum-portability cross-platform profile (same constraints as Windows + NFC/NFD).
    pub const fn cross_platform() -> Self {
        Self::windows()
    }

    /// Host OS default profile.
    pub const fn host_default() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::windows()
        }
        #[cfg(target_os = "macos")]
        {
            Self::macos()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Self::linux()
        }
    }
}

/// Which items to export (`INTERFACES.md §4.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportSelection {
    /// Export every `DIR` and `FILE` in the archive.
    All,
    /// Export specific `object_id`s (if a `DIR` is selected, includes its subtree; parent dirs
    /// needed to materialize selected items are created automatically).
    ObjectIds(Vec<u64>),
}

/// Policy when a filename requires sanitization or collision renaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenamePolicy {
    /// Apply deterministic 4-step sanitization and record mappings in `ExportPlan`.
    SanitizeAndDisambiguate,
    /// Reject export with `INVALID_PATH(15)` if any entry requires renaming.
    RejectRename,
}

/// Policy when the destination already contains a file at the mapped path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingFilePolicy {
    /// Never overwrite; fail with `INVALID_PATH(15)` / conflict error (default).
    Fail,
    /// Skip existing files and record in report.
    Skip,
    /// Save under a deterministic non-colliding suffix ` (copy-<n>)` without overwriting.
    RenameWithSuffix,
}

/// Export configuration policy (`INTERFACES.md §4.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPolicy {
    pub rename_policy: RenamePolicy,
    pub existing_file_policy: ExistingFilePolicy,
    /// If `false` (default), stop immediately on first failure and return `Err(ApateError)`
    /// with `CleanupReport`. If `true`, record per-file failures in `ExportReport` and continue
    /// remaining files (still immediately aborting on `Cancelled`/`SessionLocked`/`ReauthRequired`/`ResourceLimit`).
    pub continue_on_error: bool,
}

impl Default for ExportPolicy {
    fn default() -> Self {
        Self {
            rename_policy: RenamePolicy::SanitizeAndDisambiguate,
            existing_file_policy: ExistingFilePolicy::Fail,
            continue_on_error: false,
        }
    }
}

/// Reason a segment was modified during `plan_export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RenameReason {
    IllegalCharsOrTrailing,
    WindowsReservedName,
    CaseOrUnicodeCollision,
    PathOrSegmentTruncated,
    ExistingTargetConflict,
}

/// Single deterministic name mapping preview entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameMapping {
    pub object_id: u64,
    pub kind: DirOrFile,
    pub original_rel_path: String,
    pub mapped_rel_path: String,
    pub reasons: Vec<RenameReason>,
    /// True if original name contains Unicode BiDi control characters (security hardening #3 warning).
    pub has_bidi_control: bool,
}

/// Planned export entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedExportItem {
    pub object_id: u64,
    pub kind: DirOrFile,
    pub original_rel_path: String,
    pub mapped_rel_path: String,
    pub plain_len: u64,
    pub mtime_unix_ms: Option<i64>,
    pub has_bidi_control: bool,
    pub action: PlannedItemAction,
}

/// Scope of an export operation (`INTERFACES.md §4.7`, `TV-S03-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportScope {
    FullArchive,
    PartialSelection,
}

/// Preview plan generated by `plan_export` / `plan_export_with_probe` before writing any bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPlan {
    pub snapshot_id: [u8; SNAPSHOT_ID_LEN],
    pub scope: ExportScope,
    pub items: Vec<PlannedExportItem>,
    pub name_mappings: Vec<NameMapping>,
    pub existing_conflicts: Vec<ExistingConflict>,
    pub has_blocking_conflicts: bool,
    pub bidi_warning_object_ids: Vec<u64>,
    pub total_files_in_archive: u32,
    pub selected_files_count: u32,
    pub total_plain_bytes: u64,
    pub policy: ExportPolicy,
    pub target_fs: TargetFsProfile,
}

/// Per-item export failure entry (sanitized: numeric `object_id` and `error_code` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportItemFailure {
    pub object_id: u64,
    pub error_code: ApateErrorCode,
    pub cleanup: CleanupReport,
}

/// Execution report returned by `export` (`INTERFACES.md §4.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub scope: ExportScope,
    pub succeeded_items: Vec<u64>,
    pub skipped_items: Vec<u64>,
    pub failed_items: Vec<ExportItemFailure>,
    pub cleanup_reports: Vec<CleanupReport>,
    pub name_mappings: Vec<NameMapping>,
    pub bytes_exported: u64,
    pub unverified_remaining_count: u32,
    /// Always `false` for partial/skipped/failed exports; true ONLY if `FullArchive` with 0 failures/skips
    /// (and note: thumbnails are not exported, so full archive verification still requires `verify_all`).
    pub all_selected_files_verified: bool,
}

/// Detects Unicode BiDi override/isolate control characters (security hardening #3).
pub fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

/// Checks if a filename segment hits a Windows reserved device name (case-insensitive,
/// ignoring extension(s) after the first `.` and spaces immediately before `.`, e.g.,
/// `CON`, `CON.txt`, `CON.a.b`, `CON .txt`, `NUL`, `com1`, `lpt9.log`).
pub fn is_windows_reserved_name(segment: &str) -> bool {
    let before_dot = segment.split('.').next().unwrap_or("");
    let trimmed = before_dot.trim_end_matches(' ');
    if trimmed.len() < 3 || trimmed.len() > 4 {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Step (a): replace illegal/control characters with `_`, then loop-strip trailing `.` and `' '`.
fn step_a_sanitize(raw: &str, profile: &TargetFsProfile) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut changed = false;
    for ch in raw.chars() {
        let code = ch as u32;
        let illegal_common = ch == '/' || ch == '\\' || code <= 0x1F || code == 0x7F;
        let illegal_win = profile.forbid_windows_chars
            && matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*');
        let illegal_colon = profile.forbid_colon && ch == ':';
        if illegal_common || illegal_win || illegal_colon {
            out.push('_');
            changed = true;
        } else {
            out.push(ch);
        }
    }

    if profile.forbid_trailing_dot_space {
        while out.ends_with('.') || out.ends_with(' ') {
            out.pop();
            changed = true;
        }
    }

    if out.is_empty() || out == "." || out == ".." {
        out.clear();
        out.push('_');
        changed = true;
    }

    (out, changed)
}

/// Step (b): prefix `_` if Windows reserved device name.
fn step_b_reserved(mut name: String, profile: &TargetFsProfile) -> (String, bool) {
    if profile.forbid_windows_reserved && is_windows_reserved_name(&name) {
        name.insert(0, '_');
        (name, true)
    } else {
        (name, false)
    }
}

/// Computes canonical sibling comparison key for collision detection (Step c).
fn canonical_sibling_key(segment: &str, profile: &TargetFsProfile) -> String {
    let normalized: String = if profile.unicode_canon_equiv {
        segment.nfc().collect()
    } else {
        segment.to_owned()
    };
    if profile.case_insensitive {
        normalized.to_lowercase()
    } else {
        normalized
    }
}

/// Splits a filename into `(stem, ext_with_dot)` for `FILE`; for `DIR` returns `(name, "")`.
fn split_stem_ext(name: &str, kind: DirOrFile) -> (&str, &str) {
    if kind == DirOrFile::Dir {
        return (name, "");
    }
    match name.rfind('.') {
        Some(pos) if pos > 0 && pos + 1 < name.len() => (&name[..pos], &name[pos..]),
        _ => (name, ""),
    }
}

/// Finds the largest byte index `<= max_bytes` on a UTF-8 char boundary.
fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Builds a disambiguated / truncated segment fitting within `allowed_bytes` on UTF-8 char boundaries.
fn build_candidate_segment(
    base: &str,
    object_id: u64,
    kind: DirOrFile,
    profile: &TargetFsProfile,
    allowed_bytes: usize,
    force_id_suffix: bool,
    collision_attempt: u32,
) -> (String, bool) {
    let id_suffix = if collision_attempt == 0 {
        format!(" (id-{object_id})")
    } else {
        format!(" (id-{object_id})-{}", collision_attempt + 1)
    };

    let (stem, ext) = split_stem_ext(base, kind);

    // Try without truncation first.
    if !force_id_suffix && collision_attempt == 0 && base.len() <= allowed_bytes {
        return (base.to_owned(), false);
    }

    if !force_id_suffix && collision_attempt > 0 {
        // collision_attempt >= 1 always needs id suffix
    }

    let mut truncated = false;
    let candidate = if force_id_suffix || collision_attempt > 0 || base.len() > allowed_bytes {
        let with_id = format!("{stem}{id_suffix}{ext}");
        if with_id.len() <= allowed_bytes {
            with_id
        } else {
            truncated = true;
            // Preserve extension (if it leaves room for id_suffix + at least 1 byte stem or id_suffix itself)
            // and always preserve id_suffix for deterministic uniqueness.
            let min_suffix = id_suffix.as_str();
            let chosen_ext = if !ext.is_empty() && ext.len() + min_suffix.len() < allowed_bytes
            {
                ext
            } else {
                ""
            };
            let suffix_total = min_suffix.len() + chosen_ext.len();
            if suffix_total <= allowed_bytes {
                let stem_budget = allowed_bytes - suffix_total;
                let cut = floor_utf8_boundary(stem, stem_budget);
                let mut trimmed_stem = stem[..cut].to_owned();
                if profile.forbid_trailing_dot_space {
                    while trimmed_stem.ends_with('.') || trimmed_stem.ends_with(' ') {
                        trimmed_stem.pop();
                    }
                }
                format!("{trimmed_stem}{min_suffix}{chosen_ext}")
            } else {
                // Extreme tiny path budget fallback: compact id token `i<id>` / `i<id>_<attempt>`.
                // Always keep full compact disambiguator so fixed-point collision loop is guaranteed to terminate.
                if collision_attempt == 0 {
                    format!("i{object_id}")
                } else {
                    format!("i{object_id}_{}", collision_attempt + 1)
                }
            }
        }
    } else {
        base.to_owned()
    };

    // Re-apply step (a) trailing dot/space and step (b) reserved check after truncation!
    let (mut cleaned, _) = step_a_sanitize(&candidate, profile);
    let (res, _) = step_b_reserved(cleaned, profile);
    cleaned = res;

    // Ensure still <= allowed_bytes if `_` prefix pushed it over by 1 byte.
    if cleaned.len() > allowed_bytes && allowed_bytes >= 2 {
        truncated = true;
        let cut = floor_utf8_boundary(&cleaned, allowed_bytes);
        cleaned.truncate(cut);
        if profile.forbid_trailing_dot_space {
            while cleaned.ends_with('.') || cleaned.ends_with(' ') {
                cleaned.pop();
            }
            if cleaned.is_empty() {
                cleaned.push('_');
            }
        }
    }

    (cleaned, truncated)
}

/// Builds a budget-compliant ` (copy-N)` conflict-disambiguated filename segment within
/// `allowed_bytes`, preserving UTF-8 char boundaries, extension (when representable), and
/// Step (a)/(b) legality (`P1-06-R2-S03-02`).
///
/// Fails with `INVALID_PATH(15)` before any writes if `allowed_bytes` cannot fit a valid copy name.
fn build_conflict_copy_candidate(
    stem: &str,
    ext: &str,
    copy_suffix: &str,
    profile: &TargetFsProfile,
    allowed_bytes: usize,
    object_id: u64,
) -> Result<(String, bool), ApateError> {
    let try_assemble = |chosen_ext: &str, max_stem_bytes: usize| -> Option<String> {
        let cut = floor_utf8_boundary(stem, max_stem_bytes);
        let mut trimmed_stem = stem[..cut].to_owned();
        if profile.forbid_trailing_dot_space {
            while trimmed_stem.ends_with('.') || trimmed_stem.ends_with(' ') {
                trimmed_stem.pop();
            }
        }
        let raw = if trimmed_stem.is_empty() {
            format!("{}{}", copy_suffix.trim_start(), chosen_ext)
        } else {
            format!("{trimmed_stem}{copy_suffix}{chosen_ext}")
        };
        let (cleaned_a, _) = step_a_sanitize(&raw, profile);
        let (cleaned_b, _) = step_b_reserved(cleaned_a, profile);
        if !cleaned_b.is_empty()
            && cleaned_b != "."
            && cleaned_b != ".."
            && cleaned_b.len() <= allowed_bytes
        {
            Some(cleaned_b)
        } else {
            None
        }
    };

    // Fast path: full stem + copy_suffix + ext fits within budget with no truncation.
    let raw_full = format!("{stem}{copy_suffix}{ext}");
    if raw_full.len() <= allowed_bytes {
        let (cleaned_a, _) = step_a_sanitize(&raw_full, profile);
        let (cleaned_b, _) = step_b_reserved(cleaned_a, profile);
        if !cleaned_b.is_empty()
            && cleaned_b != "."
            && cleaned_b != ".."
            && cleaned_b.len() <= allowed_bytes
        {
            return Ok((cleaned_b, false));
        }
    }

    // Truncated path 1: preserve extension while reserving room for `copy_suffix` + `ext`.
    if !ext.is_empty() {
        let min_needed = copy_suffix.trim_start().len().saturating_add(ext.len());
        if min_needed <= allowed_bytes {
            let initial_stem_budget = allowed_bytes.saturating_sub(copy_suffix.len() + ext.len());
            if let Some(cand) = try_assemble(ext, initial_stem_budget) {
                return Ok((cand, true));
            }
            if initial_stem_budget > 0 {
                if let Some(cand) = try_assemble(ext, initial_stem_budget - 1) {
                    return Ok((cand, true));
                }
            }
            if let Some(cand) = try_assemble(ext, 0) {
                return Ok((cand, true));
            }
        }
    }

    // Truncated path 2: extension itself did not fit alongside `copy_suffix`; drop extension.
    let min_no_ext = copy_suffix.trim_start().len();
    if min_no_ext <= allowed_bytes {
        let initial_stem_budget = allowed_bytes.saturating_sub(copy_suffix.len());
        if let Some(cand) = try_assemble("", initial_stem_budget) {
            return Ok((cand, true));
        }
        if initial_stem_budget > 0 {
            if let Some(cand) = try_assemble("", initial_stem_budget - 1) {
                return Ok((cand, true));
            }
        }
        if let Some(cand) = try_assemble("", 0) {
            return Ok((cand, true));
        }
    }

    Err(ApateError::invalid_path(
        "export_conflict_path_budget_exhausted",
        "target path or segment budget cannot represent a valid non-colliding copy filename",
    )
    .with_object_id(object_id))
}

/// Unified deterministic existing-target conflict disambiguator shared by `plan_export_with_probe`
/// and runtime `export` (`P1-06-R2-S03-02`).
///
/// Enforces:
/// - `RenamePolicy::RejectRename` (always fails with `INVALID_PATH(15)` instead of silently renaming);
/// - Segment (`max_segment_bytes`) and total relative path (`max_path_bytes`) budgets;
/// - UTF-8 char-boundary truncation, extension preservation, and Step (a)/(b) legality;
/// - Sibling collision avoidance (case-insensitive / NFC) and destination existence re-check;
/// - Session liveness (`SESSION_LOCKED(16)`) and cancellation (`CANCELLED(5)`) around every probe.
#[allow(clippy::too_many_arguments)]
fn resolve_existing_conflict_segment<F>(
    base_segment: &str,
    parent_mapped_path: &str,
    object_id: u64,
    target_fs: &TargetFsProfile,
    rename_policy: RenamePolicy,
    used_siblings: &mut HashSet<String>,
    mut exists_check: F,
    session: &SessionHandle,
    cancel: &CancelToken,
) -> Result<(String, String, bool), ApateError>
where
    F: FnMut(&str) -> Result<bool, ApateError>,
{
    if rename_policy == RenamePolicy::RejectRename {
        return Err(ApateError::invalid_path(
            "rename_required_but_rejected",
            "existing destination conflict requires renaming, which policy forbids",
        )
        .with_object_id(object_id));
    }

    let parent_prefix_len = if parent_mapped_path.is_empty() {
        0
    } else {
        parent_mapped_path.len() + 1 // + '/'
    };
    if parent_prefix_len >= target_fs.max_path_bytes {
        return Err(ApateError::invalid_path(
            "export_conflict_path_budget_exhausted",
            "target path budget cannot accommodate a disambiguated filename",
        )
        .with_object_id(object_id));
    }
    let remaining_total = target_fs.max_path_bytes - parent_prefix_len;
    let allowed_segment_bytes = target_fs.max_segment_bytes.min(remaining_total);

    let (stem, ext) = split_stem_ext(base_segment, DirOrFile::File);
    const MAX_CONFLICT_ATTEMPTS: u32 = 100_000;
    let mut n: u32 = 1;

    loop {
        cancel.check()?;
        session.check_active()?;
        if n > MAX_CONFLICT_ATTEMPTS {
            return Err(ApateError::invalid_path(
                "export_conflict_disambiguation_exhausted",
                "unable to find a valid non-colliding filename within target path budget",
            )
            .with_object_id(object_id));
        }

        let copy_suffix = format!(" (copy-{n})");
        let (candidate_seg, truncated) = build_conflict_copy_candidate(
            stem,
            ext,
            &copy_suffix,
            target_fs,
            allowed_segment_bytes,
            object_id,
        )?;
        let candidate_rel = if parent_mapped_path.is_empty() {
            candidate_seg.clone()
        } else {
            format!("{parent_mapped_path}/{candidate_seg}")
        };
        if candidate_seg.len() > target_fs.max_segment_bytes
            || candidate_rel.len() > target_fs.max_path_bytes
        {
            return Err(ApateError::invalid_path(
                "export_conflict_path_budget_exhausted",
                "disambiguated filename exceeds target path or segment length budget",
            )
            .with_object_id(object_id));
        }

        let key = canonical_sibling_key(&candidate_seg, target_fs);
        if !used_siblings.contains(&key) {
            session.check_active()?;
            cancel.check()?;
            let exists = exists_check(&candidate_rel)?;
            session.check_active()?;
            cancel.check()?;
            if !exists {
                used_siblings.insert(key);
                return Ok((candidate_seg, candidate_rel, truncated));
            }
        }
        n = n.saturating_add(1);
    }
}

/// Minimal controlled snapshot entry extracted before releasing `Arc<Manifest>` (`P1-06-SEC-05`).
/// All private path strings are wrapped in `Zeroizing<String>` so they are wiped on drop.
struct PlanSnapshotEntry {
    object_id: u64,
    parent_id: u64,
    kind: DirOrFile,
    name: Zeroizing<String>,
    orig_rel_path: Zeroizing<String>,
    plain_len: u64,
    mtime_unix_ms: Option<i64>,
    depth: u16,
    subtree_max_depth: u16,
    subtree_max_raw_path: usize,
}

/// RAII zeroizer for in-flight planning state so early errors (such as `SESSION_LOCKED(16)`)
/// immediately scrub all private filenames staged before returning (`P1-06-SEC-05`).
struct PlanInFlight {
    used_keys_by_parent: HashMap<u64, HashSet<String>>,
    mapped_path_by_id: HashMap<u64, String>,
    items: Vec<PlannedExportItem>,
    name_mappings: Vec<NameMapping>,
    existing_conflicts: Vec<ExistingConflict>,
    disarmed: bool,
}

impl PlanInFlight {
    fn new(cap: usize) -> Self {
        Self {
            used_keys_by_parent: HashMap::new(),
            mapped_path_by_id: HashMap::new(),
            items: Vec::with_capacity(cap),
            name_mappings: Vec::new(),
            existing_conflicts: Vec::new(),
            disarmed: false,
        }
    }
}

impl Drop for PlanInFlight {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        for (_, set) in self.used_keys_by_parent.drain() {
            for mut s in set {
                s.zeroize();
            }
        }
        for (_, mut s) in self.mapped_path_by_id.drain() {
            s.zeroize();
        }
        for item in &mut self.items {
            item.original_rel_path.zeroize();
            item.mapped_rel_path.zeroize();
        }
        for m in &mut self.name_mappings {
            m.original_rel_path.zeroize();
            m.mapped_rel_path.zeroize();
        }
        for c in &mut self.existing_conflicts {
            c.original_rel_path.zeroize();
            c.conflicted_rel_path.zeroize();
            if let Some(ref mut r) = c.resolved_rel_path {
                r.zeroize();
            }
        }
    }
}

/// Computes deterministic export preview plan without probing a destination directory.
///
/// For destination conflict preview (`--plan-only --existing fail|skip|rename`), use
/// [`plan_export_with_probe`].
pub fn plan_export(
    session: &SessionHandle,
    selection: &ExportSelection,
    target_fs: &TargetFsProfile,
    policy: &ExportPolicy,
    cancel: &CancelToken,
) -> Result<ExportPlan, ApateError> {
    plan_export_with_probe(
        session,
        selection,
        target_fs,
        policy,
        &NoopExistingTargetProbe,
        cancel,
    )
}

/// Computes deterministic export preview plan with strictly read-only destination conflict
/// probing (`P1-06-S03-01`, `SPEC.md §6.4`). Performs ZERO directory creation and ZERO writes.
///
/// Security invariant (`P1-06-SEC-05`): releases `Arc<Manifest>` BEFORE invoking any external
/// `ExistingTargetProbe` method and re-checks both `session.check_active()` and `cancel.check()`
/// before/after every probe call and before returning `Ok(ExportPlan)`.
pub fn plan_export_with_probe(
    session: &SessionHandle,
    selection: &ExportSelection,
    target_fs: &TargetFsProfile,
    policy: &ExportPolicy,
    probe: &dyn ExistingTargetProbe,
    cancel: &CancelToken,
) -> Result<ExportPlan, ApateError> {
    cancel.check()?;
    session.check_active()?;

    let source_entity = session.source().entity_id();

    // Short critical section: extract minimal Zeroizing snapshot of selected items and IMMEDIATELY
    // drop `Arc<Manifest>` BEFORE calling any external `ExistingTargetProbe` (`P1-06-SEC-05`)!
    let (snapshot_entries, scope, total_files_in_archive): (
        Vec<PlanSnapshotEntry>,
        ExportScope,
        u32,
    ) = {
        let manifest = session.manifest_arc()?;

        // Count total FILEs in archive.
        let total_files_in_archive: u32 = manifest
            .entries()
            .iter()
            .filter(|e| e.kind() == EntryKind::File)
            .count() as u32;

        // Determine selected indices (DIR and FILE only; THUMBNAIL is never exported).
        let (selected_indices, scope): (HashSet<usize>, ExportScope) = match selection {
            ExportSelection::All => {
                let set: HashSet<usize> = manifest
                    .entries()
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| matches!(e.kind(), EntryKind::Dir | EntryKind::File))
                    .map(|(i, _)| i)
                    .collect();
                (set, ExportScope::FullArchive)
            }
            ExportSelection::ObjectIds(ids) => {
                let mut explicit_set: HashSet<usize> = HashSet::new();
                let mut selected_dirs: HashSet<u64> = HashSet::new();
                for &oid in ids {
                    let idx = manifest.index_of(oid).ok_or_else(|| {
                        ApateError::out_of_bounds(
                            "export_unknown_object_id",
                            "selected object_id not found",
                        )
                        .with_object_id(oid)
                    })?;
                    let entry = &manifest.entries()[idx];
                    if entry.kind() == EntryKind::Thumbnail {
                        return Err(ApateError::invalid_argument(
                            "cannot_export_thumbnail_directly",
                            "thumbnails cannot be selected directly for export",
                        )
                        .with_object_id(oid));
                    }
                    explicit_set.insert(idx);
                    if entry.kind() == EntryKind::Dir {
                        selected_dirs.insert(oid);
                    }
                }

                // Include descendants of selected DIRs and required ancestor DIRs of all selected items.
                let mut full_set = explicit_set.clone();
                if !selected_dirs.is_empty() {
                    for (idx, entry) in manifest.entries().iter().enumerate() {
                        if entry.kind() == EntryKind::Thumbnail {
                            continue;
                        }
                        let mut p = entry.parent_id();
                        while p != 0 {
                            if selected_dirs.contains(&p) {
                                full_set.insert(idx);
                                break;
                            }
                            p = manifest.get_by_id(p).map(|e| e.parent_id()).unwrap_or(0);
                        }
                    }
                }
                let current: Vec<usize> = full_set.iter().copied().collect();
                for idx in current {
                    let mut p = manifest.entries()[idx].parent_id();
                    while p != 0 {
                        if let Some(p_idx) = manifest.index_of(p) {
                            full_set.insert(p_idx);
                            p = manifest.entries()[p_idx].parent_id();
                        } else {
                            break;
                        }
                    }
                }

                let all_dir_file_count = manifest
                    .entries()
                    .iter()
                    .filter(|e| matches!(e.kind(), EntryKind::Dir | EntryKind::File))
                    .count();
                let scope = if full_set.len() == all_dir_file_count {
                    ExportScope::FullArchive
                } else {
                    ExportScope::PartialSelection
                };
                (full_set, scope)
            }
        };

        // Sort selected indices in topological order: depth ascending, then object_id ascending.
        let mut ordered: Vec<usize> = selected_indices.iter().copied().collect();
        ordered.sort_by_key(|&idx| {
            (
                manifest.depth_by_index(idx),
                manifest.entries()[idx].object_id(),
            )
        });

        // Compute per-node max subtree depth and raw max path length so deep subtrees exceeding
        // `target_fs.max_path_bytes` share path budget cleanly across ancestor DIR segments.
        let n = manifest.entries().len();
        let mut subtree_max_depth = vec![0u16; n];
        let mut subtree_max_raw_path = vec![0usize; n];
        for &idx in ordered.iter().rev() {
            let d = manifest.depth_by_index(idx);
            let raw_len = manifest.rel_path_by_index(idx).len();
            if d > subtree_max_depth[idx] {
                subtree_max_depth[idx] = d;
            }
            if raw_len > subtree_max_raw_path[idx] {
                subtree_max_raw_path[idx] = raw_len;
            }
            let pid = manifest.entries()[idx].parent_id();
            if pid != 0 {
                if let Some(p_idx) = manifest.index_of(pid) {
                    if subtree_max_depth[idx] > subtree_max_depth[p_idx] {
                        subtree_max_depth[p_idx] = subtree_max_depth[idx];
                    }
                    if subtree_max_raw_path[idx] > subtree_max_raw_path[p_idx] {
                        subtree_max_raw_path[p_idx] = subtree_max_raw_path[idx];
                    }
                }
            }
        }

        let mut entries_snap = Vec::with_capacity(ordered.len());
        for &idx in &ordered {
            let entry = &manifest.entries()[idx];
            let kind = match entry.kind() {
                EntryKind::Dir => DirOrFile::Dir,
                EntryKind::File => DirOrFile::File,
                EntryKind::Thumbnail => continue,
            };
            entries_snap.push(PlanSnapshotEntry {
                object_id: entry.object_id(),
                parent_id: entry.parent_id(),
                kind,
                name: Zeroizing::new(entry.name().to_owned()),
                orig_rel_path: Zeroizing::new(manifest.rel_path_by_index(idx).to_owned()),
                plain_len: entry.plain_len(),
                mtime_unix_ms: entry.mtime_unix_ms(),
                depth: manifest.depth_by_index(idx),
                subtree_max_depth: subtree_max_depth[idx],
                subtree_max_raw_path: subtree_max_raw_path[idx],
            });
        }
        // `manifest` (`Arc<Manifest>`) drops right here — NEVER held across external `probe` calls!
        (entries_snap, scope, total_files_in_archive)
    };

    session.check_active()?;
    cancel.check()?;

    let mut in_flight = PlanInFlight::new(snapshot_entries.len());
    let mut has_blocking_conflicts = false;
    let mut bidi_warning_object_ids: Vec<u64> = Vec::new();
    let mut selected_files_count: u32 = 0;
    let mut total_plain_bytes: u64 = 0;

    for entry in &snapshot_entries {
        cancel.check()?;
        session.check_active()?;

        let kind = entry.kind;
        let oid = entry.object_id;
        let pid = entry.parent_id;
        let orig_name = entry.name.as_str();
        let orig_rel_path = entry.orig_rel_path.as_str().to_owned();
        let has_bidi = contains_bidi_control(orig_name);
        if has_bidi {
            bidi_warning_object_ids.push(oid);
        }

        let parent_mapped_path = if pid == 0 {
            String::new()
        } else {
            in_flight
                .mapped_path_by_id
                .get(&pid)
                .cloned()
                .unwrap_or_default()
        };
        let parent_prefix_len = if parent_mapped_path.is_empty() {
            0
        } else {
            parent_mapped_path.len() + 1 // + '/'
        };

        // Compute remaining path budget for this segment.
        let remaining_total = target_fs.max_path_bytes.saturating_sub(parent_prefix_len);
        let levels_below = entry.subtree_max_depth.saturating_sub(entry.depth) as usize;
        let segment_path_budget = if entry.subtree_max_raw_path > target_fs.max_path_bytes
            && levels_below > 0
        {
            // Reserve room for slashes and child segments beneath this directory.
            let budget_for_chain = remaining_total.saturating_sub(levels_below);
            (budget_for_chain / (levels_below + 1)).max(1)
        } else {
            remaining_total.max(1)
        };
        let allowed_segment_bytes = target_fs.max_segment_bytes.min(segment_path_budget).max(1);

        let mut reasons: Vec<RenameReason> = Vec::new();

        // Step (a): illegal chars + loop strip trailing '.' and ' '.
        let (step_a_name, changed_a) = step_a_sanitize(orig_name, target_fs);
        if changed_a {
            reasons.push(RenameReason::IllegalCharsOrTrailing);
        }

        // Step (b): Windows reserved device names.
        let (step_b_name, changed_b) = step_b_reserved(step_a_name, target_fs);
        if changed_b {
            reasons.push(RenameReason::WindowsReservedName);
        }

        // Step (c) + Step (d) fixed-point loop: collision check + UTF-8 truncation + re-check!
        let used_siblings = in_flight.used_keys_by_parent.entry(pid).or_default();
        let mut attempt: u32 = 0;
        let mut force_id = false;
        let mut hit_collision = false;
        let mut hit_truncation = false;

        let final_segment = loop {
            let (cand, was_truncated) = build_candidate_segment(
                &step_b_name,
                oid,
                kind,
                target_fs,
                allowed_segment_bytes,
                force_id,
                attempt,
            );
            if was_truncated {
                hit_truncation = true;
            }
            let key = canonical_sibling_key(&cand, target_fs);
            if !used_siblings.contains(&key) {
                used_siblings.insert(key);
                break cand;
            }
            hit_collision = true;
            if !force_id {
                force_id = true;
            } else {
                attempt = attempt.saturating_add(1);
            }
        };

        if hit_collision {
            reasons.push(RenameReason::CaseOrUnicodeCollision);
        }
        if hit_truncation {
            reasons.push(RenameReason::PathOrSegmentTruncated);
        }

        let mut mapped_rel_path = if parent_mapped_path.is_empty() {
            final_segment.clone()
        } else {
            format!("{parent_mapped_path}/{final_segment}")
        };

        let mut action = PlannedItemAction::Create;

        // Read-only existing-target conflict & directory-boundary probe (`P1-06-S03-01`, `P1-06-SEC-05`).
        // Re-check session liveness and cancellation BEFORE and AFTER every external probe call!
        if kind == DirOrFile::Dir {
            session.check_active()?;
            cancel.check()?;
            probe.check_dir_readonly(&mapped_rel_path)?;
            session.check_active()?;
            cancel.check()?;
        } else if kind == DirOrFile::File {
            session.check_active()?;
            cancel.check()?;
            let target_exists = probe.exists_readonly(&mapped_rel_path)?;
            session.check_active()?;
            cancel.check()?;

            if target_exists {
                // Block same-source-target even during preview.
                let dst_eid = probe.target_entity_id(&mapped_rel_path);
                session.check_active()?;
                cancel.check()?;
                if let (Some(src_id), Some(dst_id)) = (source_entity.as_ref(), dst_eid) {
                    if *src_id == dst_id {
                        return Err(ApateError::same_source_target(
                            "export_same_source_target",
                            "export target resolves to the same entity as the source archive",
                        )
                        .with_object_id(oid));
                    }
                }

                let conflicted_rel_path = mapped_rel_path.clone();
                match policy.existing_file_policy {
                    ExistingFilePolicy::Fail => {
                        action = PlannedItemAction::FailExistingConflict;
                        has_blocking_conflicts = true;
                        in_flight.existing_conflicts.push(ExistingConflict {
                            object_id: oid,
                            original_rel_path: orig_rel_path.clone(),
                            conflicted_rel_path,
                            resolved_rel_path: None,
                            action,
                        });
                    }
                    ExistingFilePolicy::Skip => {
                        action = PlannedItemAction::SkipExisting;
                        in_flight.existing_conflicts.push(ExistingConflict {
                            object_id: oid,
                            original_rel_path: orig_rel_path.clone(),
                            conflicted_rel_path,
                            resolved_rel_path: None,
                            action,
                        });
                    }
                    ExistingFilePolicy::RenameWithSuffix => {
                        let (_, resolved_rel, was_trunc) = resolve_existing_conflict_segment(
                            &final_segment,
                            &parent_mapped_path,
                            oid,
                            target_fs,
                            policy.rename_policy,
                            used_siblings,
                            |cand_rel| probe.exists_readonly(cand_rel),
                            session,
                            cancel,
                        )?;
                        mapped_rel_path = resolved_rel;
                        reasons.push(RenameReason::ExistingTargetConflict);
                        if was_trunc && !reasons.contains(&RenameReason::PathOrSegmentTruncated) {
                            reasons.push(RenameReason::PathOrSegmentTruncated);
                        }
                        action = PlannedItemAction::RenameExisting;
                        in_flight.existing_conflicts.push(ExistingConflict {
                            object_id: oid,
                            original_rel_path: orig_rel_path.clone(),
                            conflicted_rel_path,
                            resolved_rel_path: Some(mapped_rel_path.clone()),
                            action,
                        });
                    }
                }
            }
        }

        if mapped_rel_path != orig_rel_path {
            if policy.rename_policy == RenamePolicy::RejectRename {
                return Err(ApateError::invalid_path(
                    "rename_required_but_rejected",
                    "export requires path sanitization or disambiguation, which policy forbids",
                )
                .with_object_id(oid));
            }
            in_flight.name_mappings.push(NameMapping {
                object_id: oid,
                kind,
                original_rel_path: orig_rel_path.clone(),
                mapped_rel_path: mapped_rel_path.clone(),
                reasons,
                has_bidi_control: has_bidi,
            });
        }

        in_flight
            .mapped_path_by_id
            .insert(oid, mapped_rel_path.clone());

        if kind == DirOrFile::File {
            selected_files_count = selected_files_count.saturating_add(1);
            total_plain_bytes = total_plain_bytes.saturating_add(entry.plain_len);
        }

        in_flight.items.push(PlannedExportItem {
            object_id: oid,
            kind,
            original_rel_path: orig_rel_path,
            mapped_rel_path,
            plain_len: entry.plain_len,
            mtime_unix_ms: entry.mtime_unix_ms,
            has_bidi_control: has_bidi,
            action,
        });
    }

    // Final release boundary check BEFORE delivering ExportPlan with private filenames (`P1-06-SEC-05`)!
    session.check_active()?;
    cancel.check()?;

    in_flight.disarmed = true;
    // Explicitly scrub internal helper maps that are not returned to caller.
    for (_, set) in in_flight.used_keys_by_parent.drain() {
        for mut s in set {
            s.zeroize();
        }
    }
    for (_, mut s) in in_flight.mapped_path_by_id.drain() {
        s.zeroize();
    }

    Ok(ExportPlan {
        snapshot_id: *session.header().snapshot_id(),
        scope,
        items: std::mem::take(&mut in_flight.items),
        name_mappings: std::mem::take(&mut in_flight.name_mappings),
        existing_conflicts: std::mem::take(&mut in_flight.existing_conflicts),
        has_blocking_conflicts,
        bidi_warning_object_ids,
        total_files_in_archive,
        selected_files_count,
        total_plain_bytes,
        policy: policy.clone(),
        target_fs: target_fs.clone(),
    })
}

/// Executes an `ExportPlan`, streaming authenticated plaintext to `sink` (`INTERFACES.md §4.7`).
///
/// Security & integrity invariants:
/// - Pre-cancel (`CancelToken`) performs 0 reads and 0 writes.
/// - Empty files (`plain_len == 0`) MUST authenticate their 16-byte `is_final = 1` final block
///   and match `content_sha256 == SHA-256(b"")` BEFORE creating the 0-byte target file!
/// - Non-empty files stream into a temporary file, verifying every chunk AEAD tag before writing
///   and verifying `content_sha256` before commit; any failure immediately calls `abort_and_cleanup()`.
/// - Same-source target overwrites are blocked with `SAME_SOURCE_TARGET(14)`.
pub fn export(
    session: &SessionHandle,
    plan: &ExportPlan,
    sink: &mut dyn ExportTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<ExportReport, ApateError> {
    // Entry first check: CancelToken (0 reads, 0 writes).
    cancel.check()?;
    session.check_active()?;

    if plan.snapshot_id != *session.header().snapshot_id() {
        return Err(ApateError::invalid_argument(
            "export_plan_snapshot_mismatch",
            "export plan does not belong to this session snapshot",
        ));
    }

    // Snapshot Copy-only export entry metadata before streaming so `Arc<Manifest>` is NOT held
    // across blocking I/O (`P1-06-SEC-05`).
    let file_meta_map: HashMap<u64, (u64, u64, [u8; 32], Option<i64>)> = {
        let manifest = session.manifest_arc()?;
        let mut map = HashMap::new();
        for item in &plan.items {
            if item.kind == DirOrFile::File {
                let entry = manifest.get_by_id(item.object_id).ok_or_else(|| {
                    ApateError::out_of_bounds(
                        "export_object_missing",
                        "planned object missing from manifest",
                    )
                    .with_object_id(item.object_id)
                })?;
                map.insert(
                    item.object_id,
                    (
                        entry.payload_offset(),
                        entry.plain_len(),
                        *entry.content_sha256(),
                        entry.mtime_unix_ms(),
                    ),
                );
            }
        }
        map
    };
    let source_entity = session.source().entity_id();
    let chunk_size = session.header().chunk_size();
    let items_total = plan.items.len() as u32;

    let mut succeeded_items: Vec<u64> = Vec::new();
    let mut skipped_items: Vec<u64> = Vec::new();
    let mut failed_items: Vec<ExportItemFailure> = Vec::new();
    let mut cleanup_reports: Vec<CleanupReport> = Vec::new();
    let mut name_mappings = plan.name_mappings.clone();
    let mut bytes_exported: u64 = 0;

    // Seed sibling keys per mapped parent directory from all planned items so runtime TOCTOU
    // disambiguation never collides with another planned sibling (`P1-06-R2-S03-02`).
    let mut runtime_used_keys_by_parent: HashMap<String, HashSet<String>> = HashMap::new();
    for planned in &plan.items {
        let (parent_dir, seg) = match planned.mapped_rel_path.rfind('/') {
            Some(p) => (&planned.mapped_rel_path[..p], &planned.mapped_rel_path[p + 1..]),
            None => ("", planned.mapped_rel_path.as_str()),
        };
        runtime_used_keys_by_parent
            .entry(parent_dir.to_owned())
            .or_default()
            .insert(canonical_sibling_key(seg, &plan.target_fs));
    }

    let mut scratch = Zeroizing::new(vec![0u8; (chunk_size as usize) + AEAD_TAG_LEN]);

    // If preview already detected blocking conflicts under `ExistingFilePolicy::Fail` and
    // `!continue_on_error`, fail before creating any directories or files!
    if plan.has_blocking_conflicts && !plan.policy.continue_on_error {
        let first_oid = plan
            .existing_conflicts
            .iter()
            .find(|c| c.action == PlannedItemAction::FailExistingConflict)
            .map(|c| c.object_id);
        let mut err = ApateError::invalid_path(
            "export_target_already_exists",
            "export destination file already exists and overwrite is disabled",
        );
        if let Some(oid) = first_oid {
            err = err.with_object_id(oid);
        }
        return Err(err);
    }

    // Create directories first (plan.items is already depth-ordered).
    for item in &plan.items {
        if item.kind != DirOrFile::Dir {
            continue;
        }
        cancel.check()?;
        session.check_active()?;

        sink.create_dir(&item.mapped_rel_path)?;
        succeeded_items.push(item.object_id);
    }

    // Export files.
    for item in &plan.items {
        if item.kind != DirOrFile::File {
            continue;
        }
        cancel.check()?;
        session.check_active()?;

        if item.action == PlannedItemAction::SkipExisting {
            skipped_items.push(item.object_id);
            continue;
        }
        if item.action == PlannedItemAction::FailExistingConflict {
            let err = ApateError::invalid_path(
                "export_target_already_exists",
                "export destination file already exists and overwrite is disabled",
            )
            .with_object_id(item.object_id);
            if plan.policy.continue_on_error {
                let cr = CleanupReport::deleted();
                cleanup_reports.push(cr.clone());
                failed_items.push(ExportItemFailure {
                    object_id: item.object_id,
                    error_code: err.code,
                    cleanup: cr,
                });
                continue;
            } else {
                return Err(err);
            }
        }

        let &(payload_offset, plain_len, expected_sha256, mtime_unix_ms) =
            file_meta_map.get(&item.object_id).ok_or_else(|| {
                ApateError::out_of_bounds("export_object_missing", "planned object missing from manifest")
                    .with_object_id(item.object_id)
            })?;

        // Re-check destination existence right before writing (guards against TOCTOU between plan & export).
        let mut target_rel_path = item.mapped_rel_path.clone();
        if sink.exists(&target_rel_path)? {
            // Check same-source protection first!
            if let (Some(src_id), Some(dst_id)) =
                (source_entity.as_ref(), sink.target_entity_id(&target_rel_path))
            {
                if *src_id == dst_id {
                    return Err(ApateError::same_source_target(
                        "export_same_source_target",
                        "export target resolves to the same entity as the source archive",
                    )
                    .with_object_id(item.object_id));
                }
            }

            match plan.policy.existing_file_policy {
                ExistingFilePolicy::Fail => {
                    let err = ApateError::invalid_path(
                        "export_target_already_exists",
                        "export destination file already exists and overwrite is disabled",
                    )
                    .with_object_id(item.object_id);
                    if plan.policy.continue_on_error {
                        let cr = CleanupReport::deleted();
                        cleanup_reports.push(cr.clone());
                        failed_items.push(ExportItemFailure {
                            object_id: item.object_id,
                            error_code: err.code,
                            cleanup: cr,
                        });
                        continue;
                    } else {
                        return Err(err);
                    }
                }
                ExistingFilePolicy::Skip => {
                    skipped_items.push(item.object_id);
                    continue;
                }
                ExistingFilePolicy::RenameWithSuffix => {
                    let (parent_mapped_path, file_part) = match target_rel_path.rfind('/') {
                        Some(p) => (&target_rel_path[..p], &target_rel_path[p + 1..]),
                        None => ("", target_rel_path.as_str()),
                    };
                    let used_siblings = runtime_used_keys_by_parent
                        .entry(parent_mapped_path.to_owned())
                        .or_default();
                    let resolved = resolve_existing_conflict_segment(
                        file_part,
                        parent_mapped_path,
                        item.object_id,
                        &plan.target_fs,
                        plan.policy.rename_policy,
                        used_siblings,
                        |cand_rel| sink.exists(cand_rel),
                        session,
                        cancel,
                    );
                    match resolved {
                        Ok((_, resolved_rel, was_trunc)) => {
                            target_rel_path = resolved_rel;
                            if let Some(existing_map) = name_mappings
                                .iter_mut()
                                .find(|m| m.object_id == item.object_id)
                            {
                                existing_map.mapped_rel_path = target_rel_path.clone();
                                if !existing_map
                                    .reasons
                                    .contains(&RenameReason::ExistingTargetConflict)
                                {
                                    existing_map
                                        .reasons
                                        .push(RenameReason::ExistingTargetConflict);
                                }
                                if was_trunc
                                    && !existing_map
                                        .reasons
                                        .contains(&RenameReason::PathOrSegmentTruncated)
                                {
                                    existing_map
                                        .reasons
                                        .push(RenameReason::PathOrSegmentTruncated);
                                }
                            } else {
                                let mut reasons = vec![RenameReason::ExistingTargetConflict];
                                if was_trunc {
                                    reasons.push(RenameReason::PathOrSegmentTruncated);
                                }
                                name_mappings.push(NameMapping {
                                    object_id: item.object_id,
                                    kind: DirOrFile::File,
                                    original_rel_path: item.original_rel_path.clone(),
                                    mapped_rel_path: target_rel_path.clone(),
                                    reasons,
                                    has_bidi_control: item.has_bidi_control,
                                });
                            }
                        }
                        Err(err) => {
                            if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                                return Err(err);
                            }
                            let cr = CleanupReport::deleted();
                            cleanup_reports.push(cr.clone());
                            failed_items.push(ExportItemFailure {
                                object_id: item.object_id,
                                error_code: err.code,
                                cleanup: cr,
                            });
                            continue;
                        }
                    }
                }
            }
        }

        // Same-source check on resolved target path as well.
        if let (Some(src_id), Some(dst_id)) =
            (source_entity.as_ref(), sink.target_entity_id(&target_rel_path))
        {
            if *src_id == dst_id {
                return Err(ApateError::same_source_target(
                    "export_same_source_target",
                    "export target resolves to the same entity as the source archive",
                )
                .with_object_id(item.object_id));
            }
        }

        let ctx = session.get_object_stream_context(item.object_id)?;

        // Empty file (`plain_len == 0`): authenticate 16 B final block AND verify content_sha256
        // BEFORE creating the 0-byte target file (`P1-05-AEAD-01`, `TV-S03-01b`, review #2)!
        if plain_len == 0 {
            let auth_res = session.read_and_open_chunk(
                &ctx,
                item.object_id,
                payload_offset,
                0,
                0,
                0,
                true,
                &mut scratch,
                cancel,
            );
            let pre_file_err: Option<ApateError> = match auth_res {
                Ok(_) => {
                    if !bool::from(EMPTY_SHA256.ct_eq(&expected_sha256)) {
                        Some(
                            ApateError::corrupt(
                                "empty_file_sha256_mismatch",
                                "empty file content_sha256 does not match SHA-256 of empty bytes",
                            )
                            .with_object_id(item.object_id),
                        )
                    } else {
                        cancel.check().and_then(|_| session.check_active()).err()
                    }
                }
                Err(e) => Some(e),
            };

            if let Some(err) = pre_file_err {
                // Target file was never created, so cleanup is honestly deleted.
                let cleanup = CleanupReport::deleted();
                if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                    return Err(err.with_cleanup(cleanup));
                }
                cleanup_reports.push(cleanup.clone());
                failed_items.push(ExportItemFailure {
                    object_id: item.object_id,
                    error_code: err.code,
                    cleanup,
                });
                continue;
            }

            let writer = match sink.begin_file(&target_rel_path, mtime_unix_ms) {
                Ok(w) => w,
                Err(err) => {
                    let cleanup = err.cleanup.clone().unwrap_or_else(CleanupReport::deleted);
                    if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                        return Err(err.with_cleanup(cleanup));
                    }
                    cleanup_reports.push(cleanup.clone());
                    failed_items.push(ExportItemFailure {
                        object_id: item.object_id,
                        error_code: err.code,
                        cleanup,
                    });
                    continue;
                }
            };

            progress.on_progress(ProgressEvent {
                bytes_done: bytes_exported,
                bytes_total: plan.total_plain_bytes,
                items_done: succeeded_items.len() as u32,
                items_total,
                current_object_id: Some(item.object_id),
            });

            // Final cancel & session-lock check right BEFORE committing empty file (`P1-06-CANCEL-01`)!
            if let Err(err) = cancel.check().and_then(|_| session.check_active()) {
                let cleanup = writer.abort_and_cleanup();
                return Err(err.with_cleanup(cleanup));
            }

            match writer.commit() {
                Ok(()) => {
                    succeeded_items.push(item.object_id);
                }
                Err(err) => {
                    // Honest cleanup report: preserve writer's real cleanup result (`P1-06-S04-01`)!
                    let cleanup = err
                        .cleanup
                        .clone()
                        .unwrap_or_else(|| CleanupReport::failed(err.code));
                    if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                        return Err(err.with_cleanup(cleanup));
                    }
                    cleanup_reports.push(cleanup.clone());
                    failed_items.push(ExportItemFailure {
                        object_id: item.object_id,
                        error_code: err.code,
                        cleanup,
                    });
                }
            }
            continue;
        }

        // Non-empty file: stream chunks into temp file via ExportFileWriter; abort_and_cleanup on ANY failure.
        let total_chunks = object_chunk_count(plain_len, chunk_size)?;
        let mut writer = sink.begin_file(&target_rel_path, mtime_unix_ms)?;
        let mut hasher = Sha256::new();
        let mut file_bytes: u64 = 0;
        let mut file_err: Option<ApateError> = None;

        for ci in 0..total_chunks {
            if let Err(e) = cancel.check().and_then(|_| session.check_active()) {
                file_err = Some(e);
                break;
            }
            let (chunk_plain_len, is_final) =
                match chunk_plain_len_and_final(plain_len, chunk_size, ci, total_chunks) {
                    Ok(v) => v,
                    Err(e) => {
                        file_err = Some(e);
                        break;
                    }
                };
            let n = match session.read_and_open_chunk(
                &ctx,
                item.object_id,
                payload_offset,
                plain_len,
                ci,
                chunk_plain_len,
                is_final,
                &mut scratch,
                cancel,
            ) {
                Ok(n) => n,
                Err(e) => {
                    file_err = Some(e);
                    break;
                }
            };

            hasher.update(&scratch[..n]);
            if let Err(e) = writer.write_all(&scratch[..n]) {
                scratch[..n + AEAD_TAG_LEN].zeroize();
                file_err = Some(e);
                break;
            }
            scratch[..n + AEAD_TAG_LEN].zeroize();

            file_bytes = file_bytes.saturating_add(n as u64);
            bytes_exported = bytes_exported.saturating_add(n as u64);
            progress.on_progress(ProgressEvent {
                bytes_done: bytes_exported,
                bytes_total: plan.total_plain_bytes,
                items_done: succeeded_items.len() as u32,
                items_total,
                current_object_id: Some(item.object_id),
            });

            // Re-check cancel/session-lock right after write & progress callback (`P1-06-CANCEL-01`)!
            if let Err(e) = cancel.check().and_then(|_| session.check_active()) {
                file_err = Some(e);
                break;
            }
        }

        if file_err.is_none() {
            let digest: [u8; 32] = hasher.finalize().into();
            if !bool::from(digest.ct_eq(&expected_sha256)) {
                file_err = Some(
                    ApateError::corrupt(
                        "content_sha256_mismatch",
                        "decrypted file SHA-256 does not match manifest content_sha256",
                    )
                    .with_object_id(item.object_id),
                );
            }
        }

        // Final cancel & session-lock check right BEFORE committing (`P1-06-CANCEL-01`)!
        if file_err.is_none() {
            if let Err(e) = cancel.check().and_then(|_| session.check_active()) {
                file_err = Some(e);
            }
        }

        if let Some(err) = file_err {
            bytes_exported = bytes_exported.saturating_sub(file_bytes);
            let cleanup = writer.abort_and_cleanup();
            if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                return Err(err.with_cleanup(cleanup));
            }
            cleanup_reports.push(cleanup.clone());
            failed_items.push(ExportItemFailure {
                object_id: item.object_id,
                error_code: err.code,
                cleanup,
            });
            continue;
        }

        match writer.commit() {
            Ok(()) => {
                succeeded_items.push(item.object_id);
            }
            Err(err) => {
                bytes_exported = bytes_exported.saturating_sub(file_bytes);
                // Honest cleanup report: preserve commit()'s actual CleanupReport (`P1-06-S04-01`)!
                let cleanup = err
                    .cleanup
                    .clone()
                    .unwrap_or_else(|| CleanupReport::failed(err.code));
                if is_fatal_export_error(err.code) || !plan.policy.continue_on_error {
                    return Err(err.with_cleanup(cleanup));
                }
                cleanup_reports.push(cleanup.clone());
                failed_items.push(ExportItemFailure {
                    object_id: item.object_id,
                    error_code: err.code,
                    cleanup,
                });
            }
        }
    }

    let exported_file_count = succeeded_items
        .iter()
        .filter(|oid| file_meta_map.contains_key(oid))
        .count() as u32;
    let unverified_remaining_count = plan
        .total_files_in_archive
        .saturating_sub(exported_file_count);
    let all_selected_files_verified =
        failed_items.is_empty() && skipped_items.is_empty() && exported_file_count == plan.selected_files_count;

    Ok(ExportReport {
        scope: plan.scope,
        succeeded_items,
        skipped_items,
        failed_items,
        cleanup_reports,
        name_mappings,
        bytes_exported,
        unverified_remaining_count,
        all_selected_files_verified,
    })
}

fn is_fatal_export_error(code: ApateErrorCode) -> bool {
    matches!(
        code,
        ApateErrorCode::Cancelled
            | ApateErrorCode::SessionLocked
            | ApateErrorCode::ReauthRequired
            | ApateErrorCode::ResourceLimit
            | ApateErrorCode::SameSourceTarget
    )
}
