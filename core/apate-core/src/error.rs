//! Unified error codes (`0..=17`) and sanitized structured error carrier (`INTERFACES.md §2`).
//!
//! Security invariant: `reason` and `safe_message` MUST NEVER contain filenames,
//! directory paths, host absolute paths, `content://` URIs, passphrases, recovery keys,
//! raw key bytes, or plaintext snippets.

use std::fmt;

/// Numeric success status code for FFI / JNI / CLI exit mapping (`OK = 0`).
pub const STATUS_OK: u32 = 0;

/// Stable cross-language error codes (`1..=17`, matching `INTERFACES.md §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ApateErrorCode {
    Unsupported = 1,
    Corrupt = 2,
    AuthFailed = 3,
    OutOfBounds = 4,
    Cancelled = 5,
    ResourceLimit = 6,
    Io = 7,
    StructureOnlyV1 = 8,
    ReauthRequired = 9,
    LocalCopyRequired = 10,
    WriteUnverified = 11,
    SourceChanged = 12,
    NoApatePayload = 13,
    SameSourceTarget = 14,
    InvalidPath = 15,
    SessionLocked = 16,
    InvalidArgument = 17,
}

impl ApateErrorCode {
    /// Returns the stable numeric error code (`1..=17`).
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the CLI process exit code matching this error code (`1..=17`).
    #[inline]
    pub const fn as_exit_code(self) -> i32 {
        self as i32
    }

    /// Returns the canonical cross-language constant name.
    pub const fn constant_name(self) -> &'static str {
        match self {
            Self::Unsupported => "UNSUPPORTED",
            Self::Corrupt => "CORRUPT",
            Self::AuthFailed => "AUTH_FAILED",
            Self::OutOfBounds => "OUT_OF_BOUNDS",
            Self::Cancelled => "CANCELLED",
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::Io => "IO",
            Self::StructureOnlyV1 => "STRUCTURE_ONLY_V1",
            Self::ReauthRequired => "REAUTH_REQUIRED",
            Self::LocalCopyRequired => "LOCAL_COPY_REQUIRED",
            Self::WriteUnverified => "WRITE_UNVERIFIED",
            Self::SourceChanged => "SOURCE_CHANGED",
            Self::NoApatePayload => "NO_APATE_PAYLOAD",
            Self::SameSourceTarget => "SAME_SOURCE_TARGET",
            Self::InvalidPath => "INVALID_PATH",
            Self::SessionLocked => "SESSION_LOCKED",
            Self::InvalidArgument => "INVALID_ARGUMENT",
        }
    }

    /// Parses a numeric code `1..=17` into an `ApateErrorCode`.
    /// Returns `None` for `0` (`OK`) or unknown values.
    pub const fn from_u32(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Unsupported),
            2 => Some(Self::Corrupt),
            3 => Some(Self::AuthFailed),
            4 => Some(Self::OutOfBounds),
            5 => Some(Self::Cancelled),
            6 => Some(Self::ResourceLimit),
            7 => Some(Self::Io),
            8 => Some(Self::StructureOnlyV1),
            9 => Some(Self::ReauthRequired),
            10 => Some(Self::LocalCopyRequired),
            11 => Some(Self::WriteUnverified),
            12 => Some(Self::SourceChanged),
            13 => Some(Self::NoApatePayload),
            14 => Some(Self::SameSourceTarget),
            15 => Some(Self::InvalidPath),
            16 => Some(Self::SessionLocked),
            17 => Some(Self::InvalidArgument),
            _ => None,
        }
    }

    /// All defined error variants in canonical code order (`1..=17`).
    pub const ALL: [Self; 17] = [
        Self::Unsupported,
        Self::Corrupt,
        Self::AuthFailed,
        Self::OutOfBounds,
        Self::Cancelled,
        Self::ResourceLimit,
        Self::Io,
        Self::StructureOnlyV1,
        Self::ReauthRequired,
        Self::LocalCopyRequired,
        Self::WriteUnverified,
        Self::SourceChanged,
        Self::NoApatePayload,
        Self::SameSourceTarget,
        Self::InvalidPath,
        Self::SessionLocked,
        Self::InvalidArgument,
    ];
}

impl fmt::Display for ApateErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.constant_name(), self.as_u32())
    }
}

/// Result of aborting and cleaning up an incomplete write/export target (`P1-05-IO-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// True if any temporary/incomplete target was removed (or never created).
    pub target_deleted: bool,
    /// True if residual partial bytes may remain on storage because deletion failed or was unsupported.
    pub residual_bytes_possible: bool,
    /// Optional error code if cleanup itself encountered an error.
    pub cleanup_error: Option<ApateErrorCode>,
}

impl CleanupReport {
    pub const fn deleted() -> Self {
        Self {
            target_deleted: true,
            residual_bytes_possible: false,
            cleanup_error: None,
        }
    }

    pub const fn failed(code: ApateErrorCode) -> Self {
        Self {
            target_deleted: false,
            residual_bytes_possible: true,
            cleanup_error: Some(code),
        }
    }
}

/// Sanitized structured error carrier (`INTERFACES.md §2.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApateError {
    pub code: ApateErrorCode,
    pub reason: &'static str,
    pub safe_message: String,
    pub object_id: Option<u64>,
    pub chunk_index: Option<u64>,
    pub detail_u64: Option<u64>,
    pub cleanup: Option<CleanupReport>,
}

impl ApateError {
    /// Constructs a sanitized `ApateError`. Callers MUST pass only static non-sensitive
    /// diagnostic messages (no filenames, paths, URIs, credentials, or plaintext).
    pub fn new(code: ApateErrorCode, reason: &'static str, safe_message: &'static str) -> Self {
        Self {
            code,
            reason,
            safe_message: safe_message.to_owned(),
            object_id: None,
            chunk_index: None,
            detail_u64: None,
            cleanup: None,
        }
    }

    pub fn with_object_id(mut self, object_id: u64) -> Self {
        self.object_id = Some(object_id);
        self
    }

    pub fn with_chunk_index(mut self, chunk_index: u64) -> Self {
        self.chunk_index = Some(chunk_index);
        self
    }

    pub fn with_detail_u64(mut self, detail: u64) -> Self {
        self.detail_u64 = Some(detail);
        self
    }

    pub fn with_cleanup(mut self, cleanup: CleanupReport) -> Self {
        self.cleanup = Some(cleanup);
        self
    }

    pub fn unsupported(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::Unsupported, reason, msg)
    }

    pub fn corrupt(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::Corrupt, reason, msg)
    }

    pub fn auth_failed(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::AuthFailed, reason, msg)
    }

    pub fn out_of_bounds(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::OutOfBounds, reason, msg)
    }

    pub fn cancelled(reason: &'static str) -> Self {
        Self::new(ApateErrorCode::Cancelled, reason, "operation cancelled")
    }

    pub fn resource_limit(reason: &'static str, msg: &'static str, detail: Option<u64>) -> Self {
        let mut e = Self::new(ApateErrorCode::ResourceLimit, reason, msg);
        e.detail_u64 = detail;
        e
    }

    pub fn io(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::Io, reason, msg)
    }

    pub fn structure_only_v1(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::StructureOnlyV1, reason, msg)
    }

    pub fn reauth_required(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::ReauthRequired, reason, msg)
    }

    pub fn local_copy_required(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::LocalCopyRequired, reason, msg)
    }

    pub fn write_unverified(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::WriteUnverified, reason, msg)
    }

    pub fn source_changed(reason: &'static str, msg: &'static str, object_id: Option<u64>) -> Self {
        let mut e = Self::new(ApateErrorCode::SourceChanged, reason, msg);
        e.object_id = object_id;
        e
    }

    pub fn no_apate_payload(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::NoApatePayload, reason, msg)
    }

    pub fn same_source_target(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::SameSourceTarget, reason, msg)
    }

    pub fn invalid_path(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::InvalidPath, reason, msg)
    }

    pub fn session_locked(reason: &'static str) -> Self {
        Self::new(
            ApateErrorCode::SessionLocked,
            reason,
            "session is locked or invalid",
        )
    }

    pub fn invalid_argument(reason: &'static str, msg: &'static str) -> Self {
        Self::new(ApateErrorCode::InvalidArgument, reason, msg)
    }

    /// Maps a `std::io::Error` into a strictly sanitized `ApateError`.
    /// Never embeds OS error message text or filesystem paths.
    pub fn from_io_error(err: &std::io::Error, reason: &'static str) -> Self {
        use std::io::ErrorKind;

        // Check OS-specific disk full / quota codes without exposing OS message text.
        #[cfg(unix)]
        if let Some(raw) = err.raw_os_error() {
            // ENOSPC = 28 (Linux/macOS), EDQUOT = 69 (macOS) / 122 (Linux), ENOMEM = 12
            if raw == 28 || raw == 69 || raw == 122 {
                return Self::resource_limit(
                    "storage_full",
                    "insufficient storage space on target",
                    None,
                );
            }
            if raw == 12 {
                return Self::resource_limit(
                    "host_out_of_memory",
                    "host memory allocation failed",
                    None,
                );
            }
        }

        match err.kind() {
            ErrorKind::OutOfMemory => Self::resource_limit(
                "host_out_of_memory",
                "host memory allocation failed",
                None,
            ),
            ErrorKind::StorageFull => Self::resource_limit(
                "storage_full",
                "insufficient storage space on target",
                None,
            ),
            ErrorKind::PermissionDenied => Self::reauth_required(
                "permission_denied",
                "storage access permission denied or revoked",
            ),
            ErrorKind::UnexpectedEof => {
                Self::io(reason, "unexpected end of stream during storage I/O")
            }
            ErrorKind::NotFound => Self::io(reason, "storage object not found"),
            ErrorKind::AlreadyExists => Self::io(reason, "target already exists"),
            ErrorKind::Interrupted => Self::io(reason, "storage I/O interrupted"),
            ErrorKind::WriteZero => Self::io(reason, "storage write made zero progress"),
            _ => Self::io(reason, "underlying storage I/O failure"),
        }
    }
}

impl fmt::Display for ApateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.code, self.reason, self.safe_message)?;
        if let Some(oid) = self.object_id {
            write!(f, " (object_id={})", oid)?;
        }
        if let Some(ci) = self.chunk_index {
            write!(f, " (chunk_index={})", ci)?;
        }
        if let Some(d) = self.detail_u64 {
            write!(f, " (detail={})", d)?;
        }
        if let Some(ref c) = self.cleanup {
            write!(
                f,
                " (cleanup: target_deleted={}, residual_bytes_possible={}",
                c.target_deleted, c.residual_bytes_possible
            )?;
            if let Some(ce) = c.cleanup_error {
                write!(f, ", cleanup_error={}", ce)?;
            }
            write!(f, ")")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApateError {}
