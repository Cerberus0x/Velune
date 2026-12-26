//! Experimental PNG carrier adapter for opaque LF-R1 payload bytes.
//!
//! The adapter keeps the original PNG byte-for-byte and appends private ancillary `apAt`
//! chunks immediately before IEND. Each chunk carries a zero-based sequence number followed
//! by at most 65,532 payload bytes. Enabled only by the isolated covers feature.

use std::sync::Arc;

use crate::budget::CancelToken;
use crate::error::ApateError;
use crate::io::{ArchiveTargetSink, ProgressEvent, ProgressSink, RandomReadAt};

const SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const PAYLOAD_TYPE: [u8; 4] = *b"apAt";
const MAX_COPY: usize = 64 * 1024;
const SEGMENT_DATA_MAX: u64 = 65_536;
const SEGMENT_PAYLOAD_MAX: u64 = SEGMENT_DATA_MAX - 4;
const MAX_SEGMENTS: u64 = 1_048_576;

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut value = i as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = make_crc_table();

#[derive(Debug, Clone, Copy)]
struct Segment {
    data_offset: u64,
    payload_len: u64,
}

#[derive(Debug)]
struct PngLayout {
    len: u64,
    iend_offset: u64,
    chunk_count: u64,
    segments: Vec<Segment>,
}

fn corrupt(reason: &'static str) -> ApateError {
    ApateError::corrupt(reason, "PNG structure is invalid")
}

fn unsupported(reason: &'static str) -> ApateError {
    ApateError::unsupported(reason, "PNG profile is unsupported")
}

fn checked_end(offset: u64, len: u64) -> Result<u64, ApateError> {
    offset
        .checked_add(len)
        .ok_or_else(|| ApateError::out_of_bounds("png_offset_overflow", "PNG offset overflow"))
}

fn read_array<const N: usize>(
    source: &dyn RandomReadAt,
    offset: u64,
) -> Result<[u8; N], ApateError> {
    let mut bytes = [0u8; N];
    source.read_exact_at(offset, &mut bytes)?;
    Ok(bytes)
}

fn read_chunk_type(source: &dyn RandomReadAt, offset: u64) -> Result<[u8; 4], ApateError> {
    read_array::<4>(source, offset)
}

fn crc_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    crc
}

fn crc_range(
    source: &dyn RandomReadAt,
    offset: u64,
    len: u64,
    cancel: &CancelToken,
) -> Result<u32, ApateError> {
    let mut crc = !0u32;
    let mut cursor = offset;
    let end = checked_end(offset, len)?;
    let mut buffer = vec![0u8; MAX_COPY];
    while cursor < end {
        cancel.check()?;
        let take = usize::try_from((end - cursor).min(MAX_COPY as u64)).expect("bounded copy size");
        source.read_exact_at(cursor, &mut buffer[..take])?;
        crc = crc_update(crc, &buffer[..take]);
        cursor = checked_end(cursor, take as u64)?;
    }
    Ok(!crc)
}

// Track packed scanlines for both plain and Adam7 images. Validate one continuous
// zlib stream across all IDAT chunks without allocating a pixel canvas.
struct Rows {
    decoder: flate2::Decompress,
    filters: std::vec::IntoIter<u64>,
    next_filter: Option<u64>,
    expected: u64,
    ended: bool,
    input: Vec<u8>,
    output: Vec<u8>,
}

impl Rows {
    fn new(
        width: u32,
        height: u32,
        color: u8,
        depth: u8,
        interlace: u8,
    ) -> Result<Self, ApateError> {
        let channels = match (color, depth) {
            (0, 1 | 2 | 4 | 8 | 16) | (3, 1 | 2 | 4 | 8) => 1,
            (2, 8 | 16) => 3,
            (4, 8 | 16) => 2,
            (6, 8 | 16) => 4,
            _ => return Err(unsupported("png_color")),
        };
        if width > 32_768 || height > 32_768 || u64::from(width) * u64::from(height) > 128_000_000 {
            return Err(ApateError::resource_limit(
                "png_pixels",
                "PNG exceeds the image budget",
                None,
            ));
        }
        let passes: &[(u32, u32, u32, u32)] = match interlace {
            0 => &[(0, 0, 1, 1)],
            1 => &[
                (0, 0, 8, 8),
                (4, 0, 8, 8),
                (0, 4, 4, 8),
                (2, 0, 4, 4),
                (0, 2, 2, 4),
                (1, 0, 2, 2),
                (0, 1, 1, 2),
            ],
            _ => return Err(corrupt("png_interlace")),
        };
        let mut offsets = Vec::new();
        let mut expected = 0u64;
        for &(x, y, dx, dy) in passes {
            if width <= x || height <= y {
                continue;
            }
            let pixels = u64::from((width - x).div_ceil(dx));
            let stride = (pixels * channels * u64::from(depth)).div_ceil(8) + 1;
            for _ in 0..(height - y).div_ceil(dy) {
                offsets.push(expected);
                expected += stride;
            }
        }
        if expected > 128 << 20 {
            return Err(ApateError::resource_limit(
                "png_pixels",
                "PNG exceeds the image budget",
                None,
            ));
        }
        let mut filters = offsets.into_iter();
        Ok(Self {
            decoder: flate2::Decompress::new(true),
            next_filter: filters.next(),
            filters,
            expected,
            ended: false,
            input: vec![0; 32 * 1024],
            output: vec![0; 32 * 1024],
        })
    }

    fn feed(
        &mut self,
        src: &dyn RandomReadAt,
        start: u64,
        end: u64,
        cancel: &CancelToken,
    ) -> Result<(), ApateError> {
        let mut pos = start;
        while pos < end {
            cancel.check()?;
            if self.ended {
                return Err(corrupt("png_idat_trailing"));
            }
            let len = (end - pos).min(self.input.len() as u64) as usize;
            src.read_exact_at(pos, &mut self.input[..len])?;
            pos = checked_end(pos, len as u64)?;
            let mut input = &self.input[..len];
            loop {
                cancel.check()?;
                let before_in = self.decoder.total_in();
                let before_out = self.decoder.total_out();
                let status = self
                    .decoder
                    .decompress(input, &mut self.output, flate2::FlushDecompress::None)
                    .map_err(|_| corrupt("png_invalid_zlib"))?;
                let used = (self.decoder.total_in() - before_in) as usize;
                let produced = (self.decoder.total_out() - before_out) as usize;
                if self.decoder.total_out() > self.expected {
                    return Err(corrupt("png_too_many_pixels"));
                }
                while let Some(at) = self.next_filter {
                    if at >= self.decoder.total_out() {
                        break;
                    }
                    if self.output[(at - before_out) as usize] > 4 {
                        return Err(corrupt("png_row_filter"));
                    }
                    self.next_filter = self.filters.next();
                }
                input = &input[used..];
                if status == flate2::Status::StreamEnd {
                    if !input.is_empty() || pos != end || self.decoder.total_out() != self.expected
                    {
                        return Err(corrupt("png_idat_length"));
                    }
                    self.ended = true;
                    break;
                }
                if input.is_empty() && produced < self.output.len() {
                    break;
                }
                if used == 0 && produced == 0 {
                    return Err(corrupt("png_zlib_stalled"));
                }
            }
        }
        Ok(())
    }
}

fn parse(source: &dyn RandomReadAt, cancel: &CancelToken) -> Result<PngLayout, ApateError> {
    cancel.check()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "png_random_access_required",
            "PNG adapter requires random access",
        ));
    }
    let len = source.len();
    if len < 8 || read_array::<8>(source, 0)? != SIGNATURE {
        return Err(corrupt("png_signature"));
    }
    let mut cursor = 8u64;
    let mut seen_ihdr = false;
    let mut rows = None;
    let mut seen_idat = false;
    let mut seen_plte = false;
    let mut color_type = 255u8;
    let mut depth = 0;
    let mut idat_closed = false;
    let mut seen_iend = false;
    let mut segments = Vec::new();
    let mut payload_started = false;
    let mut chunk_count = 0u64;
    let mut image_bytes = 0u64;
    let mut iend_offset = 0;
    while cursor < len {
        cancel.check()?;
        chunk_count += 1;
        if chunk_count > MAX_SEGMENTS + 65_536 {
            return Err(ApateError::resource_limit(
                "png_chunks",
                "Too many PNG chunks",
                None,
            ));
        }
        let header_end = checked_end(cursor, 8)?;
        if header_end > len {
            return Err(corrupt("png_truncated_chunk_header"));
        }
        let chunk_len = u64::from(u32::from_be_bytes(read_array::<4>(source, cursor)?));
        if chunk_len > 0x7fff_ffff {
            return Err(corrupt("png_chunk_length_limit"));
        }
        let kind_offset = checked_end(cursor, 4)?;
        let kind = read_chunk_type(source, kind_offset)?;
        if !kind.iter().all(u8::is_ascii_alphabetic) || kind[2].is_ascii_lowercase() {
            return Err(corrupt("png_chunk_type"));
        }
        let data_offset = checked_end(cursor, 8)?;
        let crc_offset = checked_end(data_offset, chunk_len)?;
        let chunk_end = checked_end(crc_offset, 4)?;
        if chunk_end > len {
            return Err(corrupt("png_truncated_chunk"));
        }
        let stored_crc = u32::from_be_bytes(read_array::<4>(source, crc_offset)?);
        let actual_crc = crc_range(source, kind_offset, checked_end(4, chunk_len)?, cancel)?;
        if stored_crc != actual_crc {
            return Err(corrupt("png_bad_crc"));
        }

        if !seen_ihdr {
            if kind != *b"IHDR" || chunk_len != 13 {
                return Err(corrupt("png_ihdr_first"));
            }
            let ihdr = read_array::<13>(source, data_offset)?;
            let width = u32::from_be_bytes(ihdr[0..4].try_into().unwrap());
            let height = u32::from_be_bytes(ihdr[4..8].try_into().unwrap());
            if width == 0 || height == 0 || width > 0x7fff_ffff || height > 0x7fff_ffff {
                return Err(corrupt("png_invalid_dimensions"));
            }
            if ihdr[10] != 0 || ihdr[11] != 0 {
                return Err(unsupported("png_unsupported_still_profile"));
            }
            color_type = ihdr[9];
            depth = ihdr[8];
            rows = Some(Rows::new(width, height, color_type, depth, ihdr[12])?);
            seen_ihdr = true;
        } else if kind == *b"IHDR" {
            return Err(corrupt("png_duplicate_ihdr"));
        }

        if kind == *b"acTL" || kind == *b"fcTL" || kind == *b"fdAT" {
            return Err(unsupported("png_animation_unsupported"));
        }
        if kind == *b"IDAT" {
            if color_type == 3 && !seen_plte {
                return Err(corrupt("png_missing_palette"));
            }
            if payload_started {
                return Err(corrupt("png_idat_after_payload"));
            }
            if idat_closed {
                return Err(corrupt("png_nonconsecutive_idat"));
            }
            image_bytes = checked_end(image_bytes, chunk_len)?;
            if image_bytes > 160 << 20 {
                return Err(ApateError::resource_limit(
                    "png_idat_budget",
                    "PNG image stream too large",
                    None,
                ));
            }
            rows.as_mut()
                .ok_or_else(|| corrupt("png_missing_ihdr"))?
                .feed(source, data_offset, crc_offset, cancel)?;
            seen_idat = true;
        } else if seen_idat && kind != PAYLOAD_TYPE && !seen_iend {
            idat_closed = true;
        }
        if kind == *b"PLTE" {
            if seen_plte
                || seen_idat
                || chunk_len == 0
                || chunk_len > 768
                || color_type == 3 && chunk_len / 3 > (1u64 << depth)
                || chunk_len % 3 != 0
                || matches!(color_type, 0 | 4)
            {
                return Err(corrupt("png_plte_invalid"));
            }
            seen_plte = true;
        }
        if kind == PAYLOAD_TYPE {
            if !seen_idat || segments.len() as u64 >= MAX_SEGMENTS {
                return Err(corrupt("png_payload_chunk_order"));
            }
            if !(4..=SEGMENT_DATA_MAX).contains(&chunk_len) {
                return Err(corrupt("png_payload_chunk_size"));
            }
            if !segments.is_empty()
                && segments
                    .last()
                    .is_some_and(|s: &Segment| s.payload_len != SEGMENT_PAYLOAD_MAX)
            {
                return Err(corrupt("png_payload_nonfinal_segment_short"));
            }
            let sequence = u32::from_be_bytes(read_array::<4>(source, data_offset)?);
            if u64::from(sequence) != segments.len() as u64 {
                return Err(corrupt("png_payload_sequence"));
            }
            payload_started = true;
            if segments.try_reserve(1).is_err() {
                return Err(ApateError::resource_limit(
                    "png_segment_map_allocation",
                    "segment map allocation failed",
                    None,
                ));
            }
            segments.push(Segment {
                data_offset: checked_end(data_offset, 4)?,
                payload_len: chunk_len - 4,
            });
        } else if payload_started && kind != *b"IEND" {
            return Err(corrupt("png_data_after_payload"));
        }
        if kind != *b"IHDR"
            && kind != *b"PLTE"
            && kind != *b"IDAT"
            && kind != *b"IEND"
            && kind != PAYLOAD_TYPE
            && kind[0].is_ascii_uppercase()
        {
            return Err(unsupported("png_unknown_critical_chunk"));
        }
        if kind == *b"IEND" {
            if !seen_idat || chunk_len != 0 || seen_iend {
                return Err(corrupt("png_iend_invalid"));
            }
            seen_iend = true;
            iend_offset = cursor;
            cursor = chunk_end;
            if cursor != len {
                return Err(corrupt("png_trailing_bytes"));
            }
            break;
        }
        cursor = chunk_end;
    }
    if !seen_ihdr || !seen_idat || !seen_iend || image_bytes == 0 {
        return Err(corrupt("png_required_chunk_missing"));
    }
    if !rows.is_some_and(|r| r.ended) {
        return Err(corrupt("png_incomplete_stream"));
    }
    if !segments.is_empty()
        && segments.last().is_some_and(|s| s.payload_len == 0)
        && segments.len() != 1
    {
        return Err(corrupt("png_empty_nonsole_payload_segment"));
    }
    Ok(PngLayout {
        len,
        iend_offset,
        chunk_count,
        segments,
    })
}

fn payload_len(layout: &PngLayout) -> Result<u64, ApateError> {
    layout.segments.iter().try_fold(0u64, |sum, segment| {
        sum.checked_add(segment.payload_len).ok_or_else(|| {
            ApateError::out_of_bounds("png_payload_length_overflow", "payload length overflow")
        })
    })
}

fn segment_count(payload_len: u64) -> Result<u64, ApateError> {
    let count = if payload_len == 0 {
        1
    } else {
        payload_len
            .checked_add(SEGMENT_PAYLOAD_MAX - 1)
            .ok_or_else(|| {
                ApateError::out_of_bounds("png_segment_count_overflow", "segment count overflow")
            })?
            / SEGMENT_PAYLOAD_MAX
    };
    if count > MAX_SEGMENTS {
        return Err(ApateError::resource_limit(
            "png_segment_limit",
            "payload needs too many PNG chunks",
            Some(count),
        ));
    }
    Ok(count)
}

fn write_chunk_header(sink: &mut dyn ArchiveTargetSink, data_len: u32) -> Result<(), ApateError> {
    sink.write_all(&data_len.to_be_bytes())?;
    sink.write_all(&PAYLOAD_TYPE)
}

fn write_chunk_crc(sink: &mut dyn ArchiveTargetSink, crc: u32) -> Result<(), ApateError> {
    sink.write_all(&crc.to_be_bytes())
}

/// Returns exact output length after validating the supported PNG cover.
pub fn plan(
    cover: &dyn RandomReadAt,
    payload_len: u64,
    cancel: &CancelToken,
) -> Result<u64, ApateError> {
    let layout = parse(cover, cancel)?;
    if !layout.segments.is_empty() {
        return Err(corrupt("png_cover_already_has_payload"));
    }
    let segments = segment_count(payload_len)?;
    if checked_end(layout.chunk_count, segments)? > MAX_SEGMENTS + 65_536 {
        return Err(ApateError::resource_limit(
            "png_chunks",
            "Too many PNG chunks",
            None,
        ));
    }
    let overhead = segments.checked_mul(16).ok_or_else(|| {
        ApateError::out_of_bounds("png_output_size_overflow", "output size overflow")
    })?;
    layout
        .len
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(overhead))
        .ok_or_else(|| {
            ApateError::out_of_bounds("png_output_size_overflow", "output size overflow")
        })
}

/// Streams the cover with sequenced private chunks immediately before IEND.
pub fn wrap(
    cover: &dyn RandomReadAt,
    payload: &dyn RandomReadAt,
    sink: &mut dyn ArchiveTargetSink,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let layout = parse(cover, cancel)?;
    if !layout.segments.is_empty() {
        return Err(corrupt("png_cover_already_has_payload"));
    }
    if !payload.can_seek() {
        return Err(ApateError::local_copy_required(
            "png_payload_seek",
            "Local payload required",
        ));
    }
    if sink.entity_id().is_some() && payload.entity_id() == sink.entity_id() {
        return Err(ApateError::same_source_target(
            "png_same_payload",
            "Choose a new target",
        ));
    }
    let total = plan(cover, payload.len(), cancel)?;
    let segments = segment_count(payload.len())?;
    if let (Some(source_id), Some(target_id)) = (cover.entity_id(), sink.entity_id()) {
        if source_id == target_id {
            return Err(ApateError::new(
                crate::error::ApateErrorCode::SameSourceTarget,
                "png_same_target",
                "source and target are the same entity",
            ));
        }
    }
    let mut copied = 0u64;
    let mut copy_buffer = vec![0u8; MAX_COPY];
    let mut crc_buffer = vec![0u8; MAX_COPY];
    let mut cursor = 0u64;
    while cursor < layout.iend_offset {
        cancel.check()?;
        let take = usize::try_from((layout.iend_offset - cursor).min(MAX_COPY as u64))
            .expect("bounded copy size");
        cover.read_exact_at(cursor, &mut copy_buffer[..take])?;
        sink.write_all(&copy_buffer[..take])?;
        cursor += take as u64;
        copied += take as u64;
        progress.on_progress(ProgressEvent {
            bytes_done: copied,
            bytes_total: total,
            items_done: 0,
            items_total: 1,
            current_object_id: None,
        });
    }
    let mut payload_offset = 0u64;
    for sequence in 0..segments {
        cancel.check()?;
        let amount = payload
            .len()
            .saturating_sub(payload_offset)
            .min(SEGMENT_PAYLOAD_MAX);
        let chunk_data_len = amount + 4;
        write_chunk_header(sink, chunk_data_len as u32)?;
        copied += 8;
        let mut crc = crc_update(!0u32, &PAYLOAD_TYPE);
        let sequence_bytes = (sequence as u32).to_be_bytes();
        sink.write_all(&sequence_bytes)?;
        copied += 4;
        crc = crc_update(crc, &sequence_bytes);
        let mut remaining = amount;
        while remaining > 0 {
            cancel.check()?;
            let take = usize::try_from(remaining.min(MAX_COPY as u64)).expect("bounded copy size");
            payload.read_exact_at(payload_offset, &mut crc_buffer[..take])?;
            sink.write_all(&crc_buffer[..take])?;
            crc = crc_update(crc, &crc_buffer[..take]);
            payload_offset = checked_end(payload_offset, take as u64)?;
            remaining -= take as u64;
            copied += take as u64;
            progress.on_progress(ProgressEvent {
                bytes_done: copied,
                bytes_total: total,
                items_done: 0,
                items_total: 1,
                current_object_id: None,
            });
        }
        write_chunk_crc(sink, !crc)?;
        copied += 4;
    }
    let mut rest = layout.iend_offset;
    let end = layout.len;
    while rest < end {
        cancel.check()?;
        let take = usize::try_from((end - rest).min(MAX_COPY as u64)).expect("bounded copy size");
        cover.read_exact_at(rest, &mut copy_buffer[..take])?;
        sink.write_all(&copy_buffer[..take])?;
        rest += take as u64;
        copied += take as u64;
        progress.on_progress(ProgressEvent {
            bytes_done: copied,
            bytes_total: total,
            items_done: 1,
            items_total: 1,
            current_object_id: None,
        });
    }
    if copied != total {
        return Err(ApateError::new(
            crate::error::ApateErrorCode::SourceChanged,
            "png_output_length_changed",
            "source length changed while wrapping",
        ));
    }
    sink.flush()
}

/// Opens the concatenated opaque payload as a read-only random-access view.
pub fn open(
    source: Arc<dyn RandomReadAt>,
    cancel: &CancelToken,
) -> Result<Arc<dyn RandomReadAt>, ApateError> {
    let layout = parse(source.as_ref(), cancel)?;
    if layout.segments.is_empty() {
        return Err(ApateError::new(
            crate::error::ApateErrorCode::NoApatePayload,
            "png_payload_missing",
            "PNG has no Apate payload",
        ));
    }
    let len = payload_len(&layout)?;
    Ok(Arc::new(PayloadView {
        source,
        segments: layout.segments,
        len,
    }))
}

struct PayloadView {
    source: Arc<dyn RandomReadAt>,
    segments: Vec<Segment>,
    len: u64,
}

impl RandomReadAt for PayloadView {
    fn len(&self) -> u64 {
        self.len
    }

    fn entity_id(&self) -> Option<crate::EntityIdentity> {
        self.source.entity_id()
    }

    fn can_seek(&self) -> bool {
        self.source.can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        let end = checked_end(offset, buf.len() as u64)?;
        if end > self.len {
            return Err(ApateError::out_of_bounds(
                "png_payload_read_bounds",
                "payload read exceeds view",
            ));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut logical_start = (offset / SEGMENT_PAYLOAD_MAX) * SEGMENT_PAYLOAD_MAX;
        let mut index = usize::try_from(logical_start / SEGMENT_PAYLOAD_MAX).map_err(|_| {
            ApateError::out_of_bounds("png_payload_index", "payload index exceeds platform limits")
        })?;
        let mut out = 0usize;
        while out < buf.len() {
            let segment = self
                .segments
                .get(index)
                .ok_or_else(|| corrupt("png_payload_map_gap"))?;
            let logical_end = checked_end(logical_start, segment.payload_len)?;
            let current_logical = offset + out as u64;
            let within = current_logical
                .checked_sub(logical_start)
                .ok_or_else(|| corrupt("png_payload_map_gap"))?;
            let take =
                usize::try_from((logical_end - current_logical).min((buf.len() - out) as u64))
                    .expect("bounded output slice");
            self.source
                .read_exact_at(segment.data_offset + within, &mut buf[out..out + take])?;
            out += take;
            logical_start = logical_end;
            index += 1;
        }
        Ok(())
    }
}

/// Confirms that stripping embedded payload chunks yields the exact original cover bytes.
pub fn check_cover(
    cover: &dyn RandomReadAt,
    wrapped: &dyn RandomReadAt,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let original = parse(cover, cancel)?;
    let parsed = parse(wrapped, cancel)?;
    let first = parsed
        .segments
        .first()
        .ok_or_else(|| corrupt("png_payload_missing"))?;
    if !original.segments.is_empty() || checked_end(original.iend_offset, 12)? != first.data_offset
    {
        return Err(corrupt("png_cover_layout"));
    }
    crate::lf_stream::compare_range(cover, 0, wrapped, 0, original.iend_offset, cancel)?;
    crate::lf_stream::compare_range(
        cover,
        original.iend_offset,
        wrapped,
        parsed.iend_offset,
        12,
        cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{MemoryArchiveSink, MemorySource, NoopProgress};

    fn append_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc = crc_update(!0u32, kind);
        crc = crc_update(crc, data);
        out.extend_from_slice(&(!crc).to_be_bytes());
    }

    fn fixture() -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        append_chunk(&mut out, b"IHDR", &ihdr);
        append_chunk(&mut out, b"IDAT", &[120, 156, 99, 96, 0, 2, 0, 0, 5, 0, 1]);
        append_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn fixture_with_payload(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        append_chunk(&mut out, b"IHDR", &ihdr);
        append_chunk(&mut out, b"IDAT", &[120, 156, 99, 96, 0, 2, 0, 0, 5, 0, 1]);
        for (kind, data) in chunks {
            append_chunk(&mut out, kind, data);
        }
        append_chunk(&mut out, b"IEND", &[]);
        out
    }

    #[test]
    fn wrap_open_and_cover_comparison_round_trip() {
        let cover_bytes = fixture();
        let payload_bytes = (0..140_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let cover = MemorySource::new(cover_bytes.clone());
        let payload = MemorySource::new(payload_bytes.clone());
        let expected_len = plan(&cover, payload.len(), &CancelToken::new()).unwrap();
        let mut sink = MemoryArchiveSink::new(false);
        wrap(
            &cover,
            &payload,
            &mut sink,
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
        let wrapped_bytes = sink.into_bytes();
        assert_eq!(wrapped_bytes.len() as u64, expected_len);
        let wrapped: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(wrapped_bytes));
        check_cover(&cover, wrapped.as_ref(), &CancelToken::new()).unwrap();
        let opened = open(wrapped, &CancelToken::new()).unwrap();
        let mut restored = vec![0u8; payload_bytes.len()];
        opened.read_exact_at(0, &mut restored).unwrap();
        assert_eq!(restored, payload_bytes);
    }

    #[test]
    fn rejects_corruption_duplicates_and_trailing_data() {
        let mut bad_crc = fixture();
        bad_crc[29] ^= 1;
        assert!(parse(&MemorySource::new(bad_crc), &CancelToken::new()).is_err());
        let mut trailing = fixture();
        trailing.push(0);
        assert!(parse(&MemorySource::new(trailing), &CancelToken::new()).is_err());
        let cover = MemorySource::new(fixture());
        let payload = MemorySource::new(vec![1, 2, 3]);
        let mut sink = MemoryArchiveSink::new(false);
        wrap(
            &cover,
            &payload,
            &mut sink,
            &mut NoopProgress,
            &CancelToken::new(),
        )
        .unwrap();
        let wrapped = MemorySource::new(sink.into_bytes());
        assert!(plan(&wrapped, 1, &CancelToken::new()).is_err());
    }

    #[test]
    fn rejects_payload_order_and_nonconsecutive_idat() {
        let mut wrong_sequence = 7u32.to_be_bytes().to_vec();
        wrong_sequence.extend_from_slice(&[1, 2, 3]);
        let wrong_sequence_png = fixture_with_payload(&[(b"apAt", &wrong_sequence)]);
        assert!(parse(&MemorySource::new(wrong_sequence_png), &CancelToken::new()).is_err());

        let mut short_first = 0u32.to_be_bytes().to_vec();
        short_first.extend_from_slice(&[1, 2, 3]);
        let mut second = 1u32.to_be_bytes().to_vec();
        second.extend_from_slice(&[4]);
        let short_nonfinal = fixture_with_payload(&[(b"apAt", &short_first), (b"apAt", &second)]);
        assert!(parse(&MemorySource::new(short_nonfinal), &CancelToken::new()).is_err());

        let mut out = SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        append_chunk(&mut out, b"IHDR", &ihdr);
        append_chunk(&mut out, b"IDAT", &[1]);
        append_chunk(&mut out, b"tEXt", b"x\0y");
        append_chunk(&mut out, b"IDAT", &[2]);
        append_chunk(&mut out, b"IEND", &[]);
        assert!(parse(&MemorySource::new(out), &CancelToken::new()).is_err());
    }

    #[test]
    fn rejects_cancelled_operations() {
        let token = CancelToken::new();
        token.cancel();
        assert!(plan(&MemorySource::new(fixture()), 1, &token).is_err());
    }
}
