//! I/O source/sink abstractions, bounded `OffsetSliceReader`, and `EntityIdentity`.

use std::io::Read;
use std::sync::Arc;

use crate::error::{ApateError, CleanupReport};

/// Opaque storage entity identity for blocking same-source-target overwrites (`SAME_SOURCE_TARGET(14)`).
///
/// Implementations should prefer OS-level `(dev, ino)` or platform URI/file handles,
/// falling back to canonical path hashes. Never embed raw paths into `ApateError`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EntityIdentity {
    UnixDeviceInode { dev: u64, ino: u64 },
    OpaqueKey([u8; 32]),
}

/// Random-access read-only source (`INTERFACES.md §3.1`).
///
/// Re-exported as `RandomAccessSource` for compatibility with `P1-06-R1-card.md`.
pub trait RandomReadAt: Send + Sync {
    /// Fixed, exact logical byte length of the container (or MP4 `uuid` payload slice).
    fn len(&self) -> u64;

    /// Returns true if container has zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether O(1) random positioning is supported (`false` triggers `LOCAL_COPY_REQUIRED(10)`).
    fn can_seek(&self) -> bool {
        true
    }

    /// Reads exactly `buf.len()` bytes starting at absolute byte offset `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError>;

    /// Optional entity identity for same-source-target blocking.
    fn entity_id(&self) -> Option<EntityIdentity> {
        None
    }
}

/// Alias matching `P1-06-R1-card.md` naming.
pub use RandomReadAt as RandomAccessSource;

/// Bounded slice view over a parent `RandomReadAt` (`INTERFACES.md §3.1`, `P1-05-32BIT-01`).
///
/// Validates all offset arithmetic in `u64` with checked addition before delegating.
#[derive(Debug, Clone)]
pub struct OffsetSliceReader<R: RandomReadAt> {
    inner: R,
    base_offset: u64,
    slice_len: u64,
}

impl<R: RandomReadAt> OffsetSliceReader<R> {
    /// Creates a bounded sub-slice `[base_offset .. base_offset + slice_len)` inside `inner`.
    pub fn new(inner: R, base_offset: u64, slice_len: u64) -> Result<Self, ApateError> {
        let end = base_offset
            .checked_add(slice_len)
            .ok_or_else(|| ApateError::corrupt("slice_offset_overflow", "slice bounds overflow u64"))?;
        if end > inner.len() {
            return Err(ApateError::corrupt(
                "slice_out_of_parent_bounds",
                "slice exceeds underlying source length",
            ));
        }
        Ok(Self {
            inner,
            base_offset,
            slice_len,
        })
    }

    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    pub fn inner(&self) -> &R {
        &self.inner
    }
}

impl<R: RandomReadAt> RandomReadAt for OffsetSliceReader<R> {
    fn len(&self) -> u64 {
        self.slice_len
    }

    fn can_seek(&self) -> bool {
        self.inner.can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        let len_u64 = buf.len() as u64;
        let end_rel = offset
            .checked_add(len_u64)
            .ok_or_else(|| ApateError::out_of_bounds("slice_read_overflow", "read offset + len overflow"))?;
        if end_rel > self.slice_len {
            return Err(ApateError::corrupt(
                "slice_read_past_eof",
                "requested read exceeds bounded slice length",
            ));
        }
        let abs_offset = self
            .base_offset
            .checked_add(offset)
            .ok_or_else(|| ApateError::out_of_bounds("slice_base_overflow", "absolute offset overflow"))?;
        self.inner.read_exact_at(abs_offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.inner.entity_id()
    }
}

/// Blanket implementation allowing `&dyn RandomReadAt` / `Arc<dyn RandomReadAt>` composition.
impl<T: RandomReadAt + ?Sized> RandomReadAt for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn can_seek(&self) -> bool {
        (**self).can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        (**self).read_exact_at(offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        (**self).entity_id()
    }
}

/// Allows passing `&dyn RandomReadAt` into `OffsetSliceReader` without cloning `Arc`.
pub struct BorrowedRandomReadAt<'a>(pub &'a dyn RandomReadAt);

impl RandomReadAt for BorrowedRandomReadAt<'_> {
    fn len(&self) -> u64 {
        self.0.len()
    }

    fn can_seek(&self) -> bool {
        self.0.can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        self.0.read_exact_at(offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.0.entity_id()
    }
}

/// Simple in-memory `RandomReadAt` implementation (useful for tests and small buffers).
#[derive(Debug, Clone)]
pub struct MemorySource {
    data: Vec<u8>,
    can_seek: bool,
    entity_id: Option<EntityIdentity>,
}

impl MemorySource {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            can_seek: true,
            entity_id: None,
        }
    }

    pub fn with_can_seek(mut self, can_seek: bool) -> Self {
        self.can_seek = can_seek;
        self
    }

    pub fn with_entity_id(mut self, entity_id: EntityIdentity) -> Self {
        self.entity_id = Some(entity_id);
        self
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }
}

impl RandomReadAt for MemorySource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn can_seek(&self) -> bool {
        self.can_seek
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        if !self.can_seek {
            return Err(ApateError::local_copy_required(
                "source_not_seekable",
                "source does not support random positioning",
            ));
        }
        let len_u64 = buf.len() as u64;
        let end_u64 = offset
            .checked_add(len_u64)
            .ok_or_else(|| ApateError::out_of_bounds("read_offset_overflow", "offset + len overflow"))?;
        if end_u64 > self.data.len() as u64 {
            return Err(ApateError::corrupt(
                "unexpected_eof",
                "attempted to read beyond end of source",
            ));
        }
        let start = usize::try_from(offset)
            .map_err(|_| ApateError::out_of_bounds("offset_exceeds_usize", "offset exceeds platform usize"))?;
        let end = usize::try_from(end_u64)
            .map_err(|_| ApateError::out_of_bounds("end_exceeds_usize", "end offset exceeds platform usize"))?;
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }
}

/// Sequential target sink for creating a new `.apate` archive (`P1-06-R1-card.md` §2 item 5).
///
/// Write lifecycle:
/// 1. `write_all(...)` sequentially for header, slots, manifest, and all object chunks.
/// 2. `flush()`.
/// 3. `finish()` syncs the temporary target and optionally returns an independent read-only
///    `Arc<dyn RandomReadAt>` for mandatory post-write `verify_all` BEFORE `commit()`.
/// 4. `commit()` promotes the verified temporary target to its final destination.
/// 5. On ANY failure or cancellation prior to `commit()`, `abort_and_cleanup()` closes and
///    deletes the incomplete temporary target and returns a `CleanupReport`.
pub trait ArchiveTargetSink: Send {
    fn entity_id(&self) -> Option<EntityIdentity> {
        None
    }

    fn supports_readback(&self) -> bool {
        false
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError>;

    fn flush(&mut self) -> Result<(), ApateError>;

    /// Syncs the written stream and returns an independent read handle if readback is supported.
    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError>;

    /// Atomically commits/promotes the verified temporary target to its final location.
    fn commit(&mut self) -> Result<(), ApateError> {
        Ok(())
    }

    /// Aborts writing and removes any incomplete temporary target.
    fn abort_and_cleanup(&mut self) -> CleanupReport;
}

/// In-memory `ArchiveTargetSink` supporting configurable readback and cleanup tracking.
#[derive(Debug, Default)]
pub struct MemoryArchiveSink {
    buf: Vec<u8>,
    supports_readback: bool,
    entity_id: Option<EntityIdentity>,
    aborted: bool,
    committed: bool,
}

impl MemoryArchiveSink {
    pub fn new(supports_readback: bool) -> Self {
        Self {
            buf: Vec::new(),
            supports_readback,
            entity_id: None,
            aborted: false,
            committed: false,
        }
    }

    pub fn with_entity_id(mut self, entity_id: EntityIdentity) -> Self {
        self.entity_id = Some(entity_id);
        self
    }

    pub fn data(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted
    }

    pub fn is_committed(&self) -> bool {
        self.committed
    }
}

impl ArchiveTargetSink for MemoryArchiveSink {
    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }

    fn supports_readback(&self) -> bool {
        self.supports_readback
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.buf.extend_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        Ok(())
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        if self.supports_readback {
            Ok(Some(Arc::new(MemorySource::new(self.buf.clone()))))
        } else {
            Ok(None)
        }
    }

    fn commit(&mut self) -> Result<(), ApateError> {
        self.committed = true;
        Ok(())
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.buf.clear();
        self.aborted = true;
        CleanupReport::deleted()
    }
}

/// Active file writer returned by `ExportTargetSink::begin_file`.
pub trait ExportFileWriter: Send {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError>;
    fn commit(self: Box<Self>) -> Result<(), ApateError>;
    fn abort_and_cleanup(self: Box<Self>) -> CleanupReport;
}

/// Target destination sink for exporting directories and files (`P1-06-R1-card.md` §2 item 5).
pub trait ExportTargetSink: Send {
    /// Checks whether a file or directory already exists at `target_rel_path`.
    fn exists(&self, target_rel_path: &str) -> Result<bool, ApateError>;

    /// Creates a directory (and any required intermediate directories) at `target_rel_path`.
    fn create_dir(&mut self, target_rel_path: &str) -> Result<(), ApateError>;

    /// Begins streaming a file to a temporary destination for `target_rel_path`.
    /// Must NOT overwrite an existing file when committing unless explicitly allowed.
    fn begin_file(
        &mut self,
        target_rel_path: &str,
        mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError>;

    /// Optional entity identity check against source archive to block same-source overwrites.
    fn target_entity_id(&self, _target_rel_path: &str) -> Option<EntityIdentity> {
        None
    }
}

/// Progress update payload (strictly numeric, never contains filenames or secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressEvent {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub items_done: u32,
    pub items_total: u32,
    pub current_object_id: Option<u64>,
}

/// Progress sink trait (`P1-06-R1-card.md` §2 item 5).
pub trait ProgressSink: Send {
    fn on_progress(&mut self, event: ProgressEvent);
}

/// No-op progress sink.
#[derive(Debug, Default)]
pub struct NoopProgress;

impl ProgressSink for NoopProgress {
    fn on_progress(&mut self, _event: ProgressEvent) {}
}

/// Re-openable sequential byte source for two-pass archive creation.
pub trait ReopenableDataSource: Send + Sync {
    /// Opens a fresh sequential reader positioned at byte 0.
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError>;

    /// Optional entity identity for same-source-target blocking.
    fn entity_id(&self) -> Option<EntityIdentity> {
        None
    }
}

/// In-memory `ReopenableDataSource`.
#[derive(Debug, Clone)]
pub struct MemoryDataSource {
    bytes: Arc<[u8]>,
    entity_id: Option<EntityIdentity>,
}

impl MemoryDataSource {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: Arc::from(bytes.into()),
            entity_id: None,
        }
    }

    pub fn with_entity_id(mut self, id: EntityIdentity) -> Self {
        self.entity_id = Some(id);
        self
    }
}

impl ReopenableDataSource for MemoryDataSource {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
        Ok(Box::new(std::io::Cursor::new(self.bytes.clone())))
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }
}
