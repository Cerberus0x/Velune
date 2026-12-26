//! Apate Safe V2 candidate core library (`0.1-candidate`, NOT FROZEN).
//!
//! Strictly pure safe Rust (`#![forbid(unsafe_code)]`), implementing the full
//! `spec/safe-v2-candidate/SPEC.md` and `INTERFACES.md` contract without JNI, WASM,
//! UI, network, or cloud SDK dependencies.

#![forbid(unsafe_code)]

pub mod budget;
pub mod chunk;
pub mod constants;
pub mod create;
pub mod error;
pub mod export;
pub mod header;
pub mod inspect;
pub mod io;
pub mod kdf;
#[cfg(feature = "covers")]
pub mod lf_png;
pub mod lf_stream;
pub mod manifest;
pub mod recovery_key;
pub mod rng;
pub mod session;

#[cfg(test)]
mod tests;

pub use budget::{cancel, Budget, CancelToken};
pub use chunk::{
    chunk_cipher_offset, chunk_plain_len_and_final, object_chunk_count, object_encoded_len,
};
pub use create::{
    create, plan_create, AppearanceSpec, CreateCredentials, CreateOptions, CreatePlan,
    CreateResult, ExcludedItem, ExclusionReason, SourceInput, SourceInputKind, TargetCapabilities,
    ThumbnailInput, VerificationStatus,
};
#[cfg(any(test, feature = "test-deterministic-rng"))]
pub use create::create_with_deterministic_materials;
pub use error::{ApateError, ApateErrorCode, CleanupReport, STATUS_OK};
pub use export::{
    contains_bidi_control, export, is_windows_reserved_name, plan_export, plan_export_with_probe,
    ExistingConflict, ExistingFilePolicy, ExistingTargetProbe, ExportItemFailure, ExportPlan,
    ExportPolicy, ExportReport, ExportScope, ExportSelection, NameMapping, NoopExistingTargetProbe,
    PlannedExportItem, PlannedItemAction, RenamePolicy, RenameReason, TargetFsProfile,
};
pub use header::{PassphraseSlot, PublicHeader, RecoverySlot, SafeV2PublicInfo};
pub use inspect::{inspect, probe_legacy_v1_structure, InspectMode, InspectResult, V1Confidence};
pub use io::{
    ArchiveTargetSink, BorrowedRandomReadAt, EntityIdentity, ExportFileWriter, ExportTargetSink,
    MemoryArchiveSink, MemoryDataSource, MemorySource, NoopProgress, OffsetSliceReader,
    ProgressEvent, ProgressSink, RandomAccessSource, RandomReadAt, ReopenableDataSource,
};
pub use kdf::{
    derive_argon2id_raw_key, derive_manifest_key, derive_passphrase_kek, derive_recovery_kek,
    GlobalKdfGuard, KdfProfile,
};
pub use manifest::{
    is_valid_mime_bytes, validate_entry_name, EntryKind, Manifest, ManifestEntry, ManifestHeader,
};
pub use recovery_key::{
    format_recovery_key, generate_recovery_key, parse_recovery_key, RecoveryKeyFormatted,
};
#[cfg(any(test, feature = "test-deterministic-rng"))]
pub use rng::{synth_stream, DeterministicCryptoMaterials};
pub use session::{
    list, lock, read_at, unlock, verify_all, verify_all_with_note, AppearanceVerifyNote,
    DirOrFile, ItemVerificationFailure, ListPage, ListQuery, ListSort, ListedEntry, LockReport,
    ManifestView, SessionHandle, SessionState, ThumbnailRef, UnlockCredential, VerifyAllReport,
    VerifyStatus,
};
