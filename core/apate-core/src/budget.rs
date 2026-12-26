//! Resource budgets (`Budget`) and thread-safe idempotent cancellation (`CancelToken`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::constants::*;
use crate::error::ApateError;

/// Resource limits enforced before memory allocation and external I/O (`INTERFACES.md §3.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    pub max_header_bytes: u32,
    pub max_kdf_mem_kib: u32,
    pub max_manifest_bytes: u64,
    pub max_manifest_entries: u32,
    pub max_chunk_size: u32,
    pub max_dir_depth: u16,
    pub max_thumbnail_bytes: u32,
    pub max_single_read_at_bytes: u64,
    pub max_mp4_top_level_boxes: u32,
    pub max_object_key_cache: usize,
}

impl Budget {
    /// Standard desktop/CLI budget matching `SPEC.md §10.2`.
    pub const fn standard() -> Self {
        Self {
            max_header_bytes: MAX_HEADER_BYTES,
            max_kdf_mem_kib: MAX_KDF_MEM_KIB,
            max_manifest_bytes: MAX_MANIFEST_CIPHERTEXT_BYTES,
            max_manifest_entries: MAX_MANIFEST_ENTRIES,
            max_chunk_size: MAX_CHUNK_SIZE,
            max_dir_depth: MAX_DIR_DEPTH,
            max_thumbnail_bytes: MAX_THUMBNAIL_BYTES,
            max_single_read_at_bytes: DEFAULT_SINGLE_READ_AT_BYTES,
            max_mp4_top_level_boxes: DEFAULT_MP4_TOP_LEVEL_BOXES,
            max_object_key_cache: DEFAULT_OBJECT_KEY_CACHE_ENTRIES,
        }
    }

    /// Constrained-device budget (e.g., low-memory Android or browser) matching `SPEC.md §10.2`.
    pub const fn restricted() -> Self {
        Self {
            max_header_bytes: MAX_HEADER_BYTES,
            max_kdf_mem_kib: DEFAULT_RESTRICTED_KDF_MEM_KIB,
            max_manifest_bytes: DEFAULT_RESTRICTED_MANIFEST_BYTES,
            max_manifest_entries: DEFAULT_RESTRICTED_MANIFEST_ENTRIES,
            max_chunk_size: DEFAULT_RESTRICTED_CHUNK_SIZE,
            max_dir_depth: MAX_DIR_DEPTH,
            max_thumbnail_bytes: DEFAULT_RESTRICTED_THUMBNAIL_BYTES,
            max_single_read_at_bytes: DEFAULT_RESTRICTED_SINGLE_READ_AT_BYTES,
            max_mp4_top_level_boxes: DEFAULT_MP4_TOP_LEVEL_BOXES,
            max_object_key_cache: DEFAULT_RESTRICTED_OBJECT_KEY_CACHE_ENTRIES,
        }
    }

    /// Validates that no field exceeds the absolute normative hard ceilings (`INTERFACES.md §3.2`).
    ///
    /// Note per review refinement #5: `max_header_bytes < 128` is permitted by `validate()`
    /// so that `inspect`/`unlock` return `RESOURCE_LIMIT(6)` prior to reading per `SPEC.md §3.2` step 2.
    pub fn validate(&self) -> Result<(), ApateError> {
        if self.max_header_bytes > MAX_HEADER_BYTES {
            return Err(ApateError::invalid_argument(
                "budget_max_header_bytes_exceeds_hard_cap",
                "budget max_header_bytes exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_header_bytes as u64));
        }
        if self.max_kdf_mem_kib > MAX_KDF_MEM_KIB {
            return Err(ApateError::invalid_argument(
                "budget_max_kdf_mem_kib_exceeds_hard_cap",
                "budget max_kdf_mem_kib exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_kdf_mem_kib as u64));
        }
        if self.max_manifest_bytes > MAX_MANIFEST_CIPHERTEXT_BYTES {
            return Err(ApateError::invalid_argument(
                "budget_max_manifest_bytes_exceeds_hard_cap",
                "budget max_manifest_bytes exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_manifest_bytes));
        }
        if self.max_manifest_entries > MAX_MANIFEST_ENTRIES {
            return Err(ApateError::invalid_argument(
                "budget_max_manifest_entries_exceeds_hard_cap",
                "budget max_manifest_entries exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_manifest_entries as u64));
        }
        if self.max_chunk_size > MAX_CHUNK_SIZE {
            return Err(ApateError::invalid_argument(
                "budget_max_chunk_size_exceeds_hard_cap",
                "budget max_chunk_size exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_chunk_size as u64));
        }
        if self.max_dir_depth > MAX_DIR_DEPTH {
            return Err(ApateError::invalid_argument(
                "budget_max_dir_depth_exceeds_hard_cap",
                "budget max_dir_depth exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_dir_depth as u64));
        }
        if self.max_thumbnail_bytes > MAX_THUMBNAIL_BYTES {
            return Err(ApateError::invalid_argument(
                "budget_max_thumbnail_bytes_exceeds_hard_cap",
                "budget max_thumbnail_bytes exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_thumbnail_bytes as u64));
        }
        if self.max_single_read_at_bytes > MAX_SINGLE_READ_AT_BYTES_HARD {
            return Err(ApateError::invalid_argument(
                "budget_max_single_read_at_bytes_exceeds_hard_cap",
                "budget max_single_read_at_bytes exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_single_read_at_bytes));
        }
        if self.max_mp4_top_level_boxes > MAX_MP4_TOP_LEVEL_BOXES_HARD {
            return Err(ApateError::invalid_argument(
                "budget_max_mp4_top_level_boxes_exceeds_hard_cap",
                "budget max_mp4_top_level_boxes exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_mp4_top_level_boxes as u64));
        }
        if self.max_object_key_cache > MAX_OBJECT_KEY_CACHE_ENTRIES {
            return Err(ApateError::invalid_argument(
                "budget_max_object_key_cache_exceeds_hard_cap",
                "budget max_object_key_cache exceeds normative hard ceiling",
            )
            .with_detail_u64(self.max_object_key_cache as u64));
        }
        Ok(())
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::standard()
    }
}

/// Thread-safe, clonable, idempotent cancellation token (`INTERFACES.md §3.2`, `P1-05-CANCEL-01`).
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Marks this token as cancelled. Strictly idempotent.
    #[inline]
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns true if cancellation has been requested.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns `Err(ApateErrorCode::Cancelled)` if cancelled.
    #[inline]
    pub fn check(&self) -> Result<(), ApateError> {
        if self.is_cancelled() {
            Err(ApateError::cancelled("operation_cancelled"))
        } else {
            Ok(())
        }
    }
}

/// Idempotent top-level cancel helper matching `INTERFACES.md §4.9`.
pub fn cancel(token: &CancelToken) -> Result<(), ApateError> {
    token.cancel();
    Ok(())
}
