//! Opt-in candidate dispatcher. Never interpret a failed protected input as V1.
use apate_core::{lf_png, ApateError, Budget, CancelToken, PublicHeader, RandomReadAt};
use std::sync::Arc;
pub mod carriers;
#[path = "lf_media.rs"]
mod media;

pub const PNG: [u8; 8] = *b"\x89PNG\r\n\x1a\n";

pub fn prefix(source: &dyn RandomReadAt) -> Result<[u8; 8], ApateError> {
    if source.len() < 8 {
        return Err(ApateError::unsupported("lf_short", "Input is too short"));
    }
    let mut prefix = [0; 8];
    source.read_exact_at(0, &mut prefix)?;
    Ok(prefix)
}

/// The public cover is not authenticated. Pass only the selected payload to the core.
pub fn payload(
    source: Arc<dyn RandomReadAt>,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<Arc<dyn RandomReadAt>, ApateError> {
    cancel.check()?;
    budget.validate()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "lf_seek",
            "Choose a seekable copy",
        ));
    }
    let sig = prefix(source.as_ref())?;
    if let Some(f) = carriers::Format::detect(&sig) {
        let view = carriers::open(f, source, cancel)?;
        PublicHeader::parse_and_validate(view.as_ref(), budget, cancel, true)?;
        return Ok(view);
    }
    if &sig[4..] == b"ftyp" {
        if let Some(off) = tagged_offset(source.as_ref(), budget, cancel)? {
            let n = source.len() - off;
            let view = apate_core::OffsetSliceReader::new(source, off, n)?;
            PublicHeader::parse_and_validate(&view, budget, cancel, true)?;
            return Ok(Arc::new(view));
        }
    }
    if sig == PNG {
        let view = lf_png::open(source, cancel)?;
        PublicHeader::parse_and_validate(view.as_ref(), budget, cancel, true)?;
        Ok(view)
    } else {
        Ok(crate::open_apate_payload(source, budget, cancel)?.payload_source)
    }
}

// Separate from the P1-05 UUID. FFmpeg rejects a single multi-GiB uuid box.
// A 64-bit explicitly tagged free box can be discarded on remux. Never infer
// that an unmarked free box contains a snapshot, and never concatenate boxes.
pub(crate) const MARK: [u8; 16] = *b"APATE-LF-FREE-01";
pub const UUID_LIMIT: u64 = 1 << 30;

pub fn header(n: u64) -> Result<Vec<u8>, ApateError> {
    let canonical = crate::encode_apate_uuid_box_header(n)?;
    if n <= UUID_LIMIT {
        return Ok(canonical.as_slice().to_vec());
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(b"\0\0\0\x01free");
    out.extend_from_slice(&n.checked_add(32).ok_or_else(layout)?.to_be_bytes());
    out.extend_from_slice(&MARK);
    Ok(out)
}
fn layout() -> ApateError {
    ApateError::corrupt("lf_free_layout", "Invalid LF experimental payload layout")
}

pub fn tagged_offset(
    source: &dyn RandomReadAt,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<Option<u64>, ApateError> {
    cancel.check()?;
    budget.validate()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "lf_seek",
            "Choose a seekable copy",
        ));
    }
    let mut pos = 0u64;
    let mut count = 0;
    let mut canonical = false;
    let mut movie = None;
    let mut data = Vec::new();
    let mut fragments = Vec::new();
    let mut tagged = None;
    while pos < source.len() {
        cancel.check()?;
        count += 1;
        if count > budget.max_mp4_top_level_boxes {
            return Err(ApateError::resource_limit(
                "lf_boxes",
                "Too many boxes",
                None,
            ));
        }
        let left = source.len() - pos;
        if left < 8 {
            return Err(layout());
        }
        let mut hdr = [0; 8];
        source.read_exact_at(pos, &mut hdr)?;
        let tag = &hdr[4..];
        let short = u32::from_be_bytes(hdr[..4].try_into().unwrap());
        let (len, h) = match short {
            0 => (left, 8u64),
            1 if left >= 16 => {
                let mut wide = [0; 8];
                source.read_exact_at(pos + 8, &mut wide)?;
                (u64::from_be_bytes(wide), 16)
            }
            1..=7 => return Err(layout()),
            v => (u64::from(v), 8),
        };
        if len < h || len > left || (pos == 0 && (tag != b"ftyp" || len < h + 8)) {
            return Err(layout());
        }
        match tag {
            b"ftyp" if pos == 0 && len >= h + 8 && (len - h) % 4 == 0 => {
                let mut major = [0; 4];
                source.read_exact_at(h, &mut major)?;
                if !matches!(
                    &major,
                    b"isom"
                        | b"iso2"
                        | b"iso3"
                        | b"iso4"
                        | b"iso5"
                        | b"iso6"
                        | b"iso7"
                        | b"iso8"
                        | b"iso9"
                        | b"mp41"
                        | b"mp42"
                        | b"avc1"
                        | b"hvc1"
                        | b"hev1"
                        | b"av01"
                        | b"qt  "
                        | b"MSNV"
                        | b"M4V "
                        | b"M4VH"
                        | b"M4VP"
                        | b"dash"
                        | b"cmfc"
                        | b"cmfs"
                        | b"F4V "
                ) {
                    return Err(ApateError::unsupported("lf_brand", "Unverified MP4 brand"));
                }
            }
            b"ftyp" => return Err(layout()),
            b"moof" if movie.is_some() && len > h => fragments.push((pos, pos + h, pos + len)),
            b"moof" => return Err(layout()),
            b"mfra" if fragments.is_empty() => return Err(layout()),
            b"moov" if movie.is_none() && len > h => movie = Some((pos + h, pos + len)),
            b"mdat" if len > h => data.push((pos + h, pos + len)),
            b"moov" | b"mdat" => return Err(layout()),
            _ => {}
        }
        if tag == b"uuid" && len < h + 16 {
            return Err(layout());
        }
        if (tag == b"free" || tag == b"uuid") && len >= h + 16 {
            let mut id = [0; 16];
            source.read_exact_at(pos + h, &mut id)?;
            if tag == b"uuid" && id == crate::APATE_V2_CANDIDATE_UUID {
                canonical = true;
            }
            if tag == b"free" && id == MARK {
                if canonical || short != 1 || len != left || len <= 32 {
                    return Err(layout());
                }
                tagged = Some(pos + 32);
            }
        }
        pos += len;
    }
    media::validate(source, movie.ok_or_else(layout)?, &data, &fragments, cancel)?;
    Ok(tagged)
}
