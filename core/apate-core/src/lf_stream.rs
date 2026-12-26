//! Bounded streaming helpers for the isolated P1-LF candidate.
//!
//! These helpers operate on opaque bytes and do not implement or alter any
//! Safe V2 format or cryptographic behavior.

use crate::budget::CancelToken;
use crate::error::ApateError;
use crate::io::{ArchiveTargetSink, ProgressEvent, ProgressSink, RandomReadAt};

const COPY_BUFFER_BYTES: usize = 64 * 1024;
const SPACE_MARGIN_BYTES: u64 = 16 * 1024 * 1024;

/// Copies an exact byte range to a new sequential target using at most 64 KiB.
///
/// Any error aborts the target and attaches the cleanup result to the error.
/// Successful copying leaves final flush, readback verification, and commit to
/// the caller, which may still need to append other archive sections.
pub fn copy_range(
    source: &dyn RandomReadAt,
    offset: u64,
    len: u64,
    sink: &mut dyn ArchiveTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let end = offset.checked_add(len).ok_or_else(|| {
        ApateError::out_of_bounds("lf_copy_range_overflow", "copy range exceeds u64")
    })?;
    if end > source.len() {
        return Err(ApateError::out_of_bounds(
            "lf_copy_range_out_of_bounds",
            "copy range exceeds source length",
        ));
    }

    let result: Result<(), ApateError> = (|| {
        let mut buffer = [0u8; COPY_BUFFER_BYTES];
        let mut copied = 0u64;
        while copied < len {
            cancel.check()?;
            let remaining = len - copied;
            let amount = usize::try_from(remaining.min(COPY_BUFFER_BYTES as u64))
                .expect("bounded by the fixed buffer size");
            let read_offset = offset.checked_add(copied).ok_or_else(|| {
                ApateError::out_of_bounds("lf_copy_offset_overflow", "copy offset exceeds u64")
            })?;
            source.read_exact_at(read_offset, &mut buffer[..amount])?;
            cancel.check()?;
            sink.write_all(&buffer[..amount])?;
            copied = copied.checked_add(amount as u64).ok_or_else(|| {
                ApateError::out_of_bounds("lf_copy_progress_overflow", "copy progress exceeds u64")
            })?;
            progress.on_progress(ProgressEvent {
                bytes_done: copied,
                bytes_total: len,
                items_done: 0,
                items_total: 0,
                current_object_id: None,
            });
        }
        cancel.check()?;
        Ok(())
    })();

    result.map_err(|error| error.with_cleanup(sink.abort_and_cleanup()))
}

/// Compares two exact source ranges with a bounded buffer and checked offsets.
pub fn compare_range(
    a: &dyn RandomReadAt,
    ao: u64,
    b: &dyn RandomReadAt,
    bo: u64,
    len: u64,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let a_end = ao.checked_add(len).ok_or_else(|| {
        ApateError::out_of_bounds("lf_compare_a_overflow", "first range exceeds u64")
    })?;
    let b_end = bo.checked_add(len).ok_or_else(|| {
        ApateError::out_of_bounds("lf_compare_b_overflow", "second range exceeds u64")
    })?;
    if a_end > a.len() || b_end > b.len() {
        return Err(ApateError::out_of_bounds(
            "lf_compare_out_of_bounds",
            "comparison range exceeds source length",
        ));
    }

    let mut left = [0u8; COPY_BUFFER_BYTES];
    let mut right = [0u8; COPY_BUFFER_BYTES];
    let mut compared = 0u64;
    while compared < len {
        cancel.check()?;
        let amount = usize::try_from((len - compared).min(COPY_BUFFER_BYTES as u64))
            .expect("bounded by the fixed buffer size");
        let a_offset = ao.checked_add(compared).ok_or_else(|| {
            ApateError::out_of_bounds("lf_compare_a_offset_overflow", "first offset exceeds u64")
        })?;
        let b_offset = bo.checked_add(compared).ok_or_else(|| {
            ApateError::out_of_bounds("lf_compare_b_offset_overflow", "second offset exceeds u64")
        })?;
        a.read_exact_at(a_offset, &mut left[..amount])?;
        b.read_exact_at(b_offset, &mut right[..amount])?;
        if left[..amount] != right[..amount] {
            return Err(ApateError::source_changed(
                "lf_ranges_differ",
                "source ranges differ",
                None,
            ));
        }
        compared = compared.checked_add(amount as u64).ok_or_else(|| {
            ApateError::out_of_bounds("lf_compare_progress_overflow", "comparison exceeds u64")
        })?;
    }
    cancel.check()
}

/// Returns required free space for output plus an additional file and 16 MiB margin.
pub fn require_space(
    output_bytes: u64,
    extra_bytes: u64,
    available: u64,
) -> Result<u64, ApateError> {
    let required = output_bytes
        .checked_add(extra_bytes)
        .and_then(|total| total.checked_add(SPACE_MARGIN_BYTES))
        .ok_or_else(|| {
            ApateError::resource_limit("lf_space_overflow", "space requirement exceeds u64", None)
        })?;
    if available < required {
        return Err(ApateError::resource_limit(
            "lf_insufficient_space",
            "available space is below the required amount",
            Some(required),
        ));
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ApateErrorCode, CleanupReport};
    use crate::io::{MemoryArchiveSink, MemorySource};
    use std::sync::Arc;

    #[derive(Default)]
    struct RecordingProgress(Vec<ProgressEvent>);

    impl ProgressSink for RecordingProgress {
        fn on_progress(&mut self, event: ProgressEvent) {
            self.0.push(event);
        }
    }

    struct FaultSource {
        inner: MemorySource,
        fail_at: u64,
    }

    impl RandomReadAt for FaultSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
            if offset >= self.fail_at {
                return Err(ApateError::io(
                    "synthetic_read_failure",
                    "synthetic read failed",
                ));
            }
            self.inner.read_exact_at(offset, buf)
        }
    }

    struct FaultSink {
        bytes: Vec<u8>,
        fail_after: usize,
        aborted: bool,
    }

    impl ArchiveTargetSink for FaultSink {
        fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
            if self.bytes.len() >= self.fail_after {
                return Err(ApateError::io(
                    "synthetic_write_failure",
                    "synthetic write failed",
                ));
            }
            self.bytes.extend_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), ApateError> {
            Ok(())
        }

        fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
            Ok(None)
        }

        fn abort_and_cleanup(&mut self) -> CleanupReport {
            self.bytes.clear();
            self.aborted = true;
            CleanupReport::deleted()
        }
    }

    #[test]
    fn copies_empty_single_byte_and_chunk_boundary_ranges() {
        let bytes: Vec<u8> = (0..(COPY_BUFFER_BYTES * 2 + 1)).map(|n| n as u8).collect();
        let source = MemorySource::new(bytes.clone());
        let mut sink = MemoryArchiveSink::new(false);
        let mut progress = RecordingProgress::default();
        copy_range(&source, 0, 0, &mut sink, &mut progress, &CancelToken::new()).unwrap();
        assert!(sink.data().is_empty());
        assert!(progress.0.is_empty());

        copy_range(&source, 3, 1, &mut sink, &mut progress, &CancelToken::new()).unwrap();
        assert_eq!(sink.data(), &[bytes[3]]);
        sink.abort_and_cleanup();
        progress.0.clear();

        copy_range(
            &source,
            17,
            (bytes.len() - 17) as u64,
            &mut sink,
            &mut progress,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(sink.data(), &bytes[17..]);
        assert_eq!(progress.0.len(), 2);
        assert_eq!(progress.0[0].bytes_done, COPY_BUFFER_BYTES as u64);
        assert_eq!(progress.0[1].bytes_done, (bytes.len() - 17) as u64);
    }

    #[test]
    fn rejects_bounds_overflow_and_cleans_partial_read_or_write_failures() {
        let source = MemorySource::new(vec![1; COPY_BUFFER_BYTES * 2]);
        let mut sink = MemoryArchiveSink::new(false);
        let error = copy_range(
            &source,
            u64::MAX,
            1,
            &mut sink,
            &mut RecordingProgress::default(),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(error.code, ApateErrorCode::OutOfBounds);
        assert!(!sink.is_aborted());

        let fault_source = FaultSource {
            inner: source,
            fail_at: COPY_BUFFER_BYTES as u64,
        };
        let error = copy_range(
            &fault_source,
            0,
            (COPY_BUFFER_BYTES * 2) as u64,
            &mut sink,
            &mut RecordingProgress::default(),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(error.code, ApateErrorCode::Io);
        assert_eq!(error.cleanup, Some(CleanupReport::deleted()));
        assert!(sink.is_aborted());
        assert!(sink.data().is_empty());

        let mut failing_sink = FaultSink {
            bytes: Vec::new(),
            fail_after: COPY_BUFFER_BYTES,
            aborted: false,
        };
        let source = MemorySource::new(vec![9; COPY_BUFFER_BYTES * 2]);
        let error = copy_range(
            &source,
            0,
            (COPY_BUFFER_BYTES * 2) as u64,
            &mut failing_sink,
            &mut RecordingProgress::default(),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(error.code, ApateErrorCode::Io);
        assert!(failing_sink.aborted);
        assert!(failing_sink.bytes.is_empty());
    }

    #[test]
    fn cancellation_aborts_copy_and_comparison() {
        let source = MemorySource::new(vec![1; COPY_BUFFER_BYTES]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let mut sink = MemoryArchiveSink::new(false);
        let error = copy_range(
            &source,
            0,
            source.len(),
            &mut sink,
            &mut RecordingProgress::default(),
            &cancel,
        )
        .unwrap_err();
        assert_eq!(error.code, ApateErrorCode::Cancelled);
        assert!(sink.is_aborted());
        assert_eq!(
            compare_range(&source, 0, &source, 0, source.len(), &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Cancelled
        );
    }

    #[test]
    fn compare_detects_differences_and_range_errors() {
        let a = MemorySource::new(vec![1, 2, 3, 4]);
        let b = MemorySource::new(vec![1, 2, 9, 4]);
        assert_eq!(compare_range(&a, 0, &a, 0, 4, &CancelToken::new()), Ok(()));
        assert_eq!(
            compare_range(&a, 0, &b, 0, 4, &CancelToken::new())
                .unwrap_err()
                .code,
            ApateErrorCode::SourceChanged
        );
        assert_eq!(
            compare_range(&a, u64::MAX, &b, 0, 2, &CancelToken::new())
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            compare_range(&a, 0, &b, 3, 2, &CancelToken::new())
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
    }

    #[test]
    fn space_budget_includes_margin_and_checks_overflow() {
        let margin = SPACE_MARGIN_BYTES;
        assert_eq!(require_space(10, 20, margin + 30), Ok(margin + 30));
        assert_eq!(
            require_space(10, 20, margin + 29).unwrap_err().code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(
            require_space(u64::MAX, 1, u64::MAX).unwrap_err().code,
            ApateErrorCode::ResourceLimit
        );
    }
}
