//! Validate cover framing. Decode the public media independently during acceptance.
const MAX_BYTES: usize = 32 << 20;
const MAX_PIXELS: u64 = 40_000_000;
const MAX_TOTAL_PIXELS: u64 = 80_000_000;
const MAX_FRAMES: usize = 512;

pub fn insertion(cover: &[u8]) -> Option<usize> {
    if cover.is_empty() || cover.len() > MAX_BYTES {
        return None;
    }
    if cover.starts_with(&[0xFFu8, 0xD8]) {
        jpeg(cover, false).map(|(at, _)| at)
    } else if cover.starts_with(b"GIF87a") || cover.starts_with(b"GIF89a") {
        gif(cover)
    } else {
        None
    }
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}
fn le16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

fn dqt(mut s: &[u8]) -> Option<()> {
    if s.is_empty() {
        return None;
    }
    while let Some((&p, r)) = s.split_first() {
        if p >> 4 > 1 || p & 15 > 3 {
            return None;
        }
        let n = 64usize << (p >> 4);
        s = r.get(n..)?;
    }
    Some(())
}

fn dht(mut s: &[u8]) -> Option<()> {
    if s.is_empty() {
        return None;
    }
    while let Some((&th, r)) = s.split_first() {
        let n: usize = r.get(..16)?.iter().map(|&x| x as usize).sum();
        if th >> 4 > 1 || th & 15 > 3 || n == 0 || n > 256 {
            return None;
        }
        s = r.get(16 + n..)?;
    }
    Some(())
}

fn jpeg(b: &[u8], still: bool) -> Option<(usize, usize)> {
    let (mut i, mut nf_opt, mut comps) = (2usize, None::<u8>, [0u8; 4]);
    let (mut qt, mut ht) = (false, false);
    let mut mode = 0;
    let mut first_scan = None;
    let mut bands = [[None; 64]; 4];
    // Each segment, including every progressive scan, counts against this bound.
    for _ in 0..4096 {
        if *b.get(i)? != 0xFF {
            return None;
        }
        let (start, mut j) = (i, i + 1);
        while *b.get(j)? == 0xFF {
            j += 1;
        }
        let m = *b.get(j)?;
        if m == 0 {
            return None;
        }
        i = j + 1;
        if m == 0xDA {
            let arithmetic = matches!(mode, 0xc9..=0xcb);
            let progressive = matches!(mode, 0xc2 | 0xca);
            let lossless = matches!(mode, 0xc3 | 0xcb);
            if (!qt && !lossless) || (!ht && !arithmetic) {
                return None;
            }
            let (nf, len) = (nf_opt? as usize, be16(b, i)?);
            let seg = b.get(i + 2..i.checked_add(len)?)?;
            let ns = *seg.first()? as usize;
            if ns == 0 || ns > nf || seg.len() != 4 + 2 * ns {
                return None;
            }
            for k in 0..ns {
                let (cs, tt) = (*seg.get(1 + 2 * k)?, *seg.get(2 + 2 * k)?);
                if tt >> 4 > 3
                    || tt & 15 > 3
                    || !comps.get(..nf)?.contains(&cs)
                    || (0..k).any(|q| seg.get(1 + 2 * q) == Some(&cs))
                {
                    return None;
                }
            }
            let tail = &seg[1 + 2 * ns..];
            let (ss, se, ah, al) = (tail[0], tail[1], tail[2] >> 4, tail[2] & 15);
            let range = if progressive {
                if ss > se
                    || se > 63
                    || (ss == 0 && se != 0)
                    || (ss != 0 && ns != 1)
                    || al > 13
                    || ah > 13
                    || (ah != 0 && ah != al + 1)
                {
                    return None;
                }
                ss..=se
            } else if lossless {
                if !(1..=7).contains(&ss) || se != 0 || ah != 0 {
                    return None;
                }
                0..=0
            } else {
                if tail != [0, 63, 0] {
                    return None;
                }
                0..=63
            };
            for k in 0..ns {
                let component = comps[..nf].iter().position(|&v| v == seg[1 + 2 * k])?;
                if progressive && ss > 0 && bands[component][0].is_none() {
                    return None;
                }
                for band in range.clone() {
                    let prev = &mut bands[component][band as usize];
                    if *prev != (ah != 0).then_some(ah) {
                        return None;
                    }
                    *prev = Some(al);
                }
            }
            first_scan.get_or_insert(start);
            i = i.checked_add(len)?;
            let mut data = false;
            loop {
                let x = *b.get(i)?;
                if x != 0xFF {
                    data = true;
                    i += 1;
                    continue;
                }
                let mut k = i + 1;
                if *b.get(k)? == 0 {
                    data = true;
                    i += 2;
                    continue;
                }
                while *b.get(k)? == 0xFF {
                    k += 1;
                }
                let c = *b.get(k)?;
                if c == 0 {
                    return None;
                }
                if (0xD0..=0xD7).contains(&c) {
                    if !data {
                        return None;
                    }
                    data = false;
                    i = k + 1;
                    continue;
                }
                if !data && !(arithmetic && progressive && ah != 0) {
                    return None;
                }
                // Leave the next marker for the bounded outer loop.
                break;
            }
            continue;
        }
        if m == 0xd9 {
            if bands[..nf_opt? as usize].iter().any(|v| v[0].is_none()) {
                return None;
            }
            let tail = &b[i..];
            // Camera alignment padding, including fill bytes.
            // Never accept an arbitrary payload just because an earlier scan ended.
            if !still && !(tail.len() <= 4096 && tail.iter().all(|&v| v == 0 || v == 255)) {
                return None;
            }
            return Some((first_scan?, i));
        }
        if !(0xC0..=0xFE).contains(&m) || (0xD0..=0xD9).contains(&m) {
            return None;
        }
        let end = i.checked_add(be16(b, i)?)?;
        let seg = b.get(i + 2..end)?;
        i = end;
        match m {
            0xC0..=0xC3 | 0xC9..=0xCB => {
                mode = m;
                if nf_opt.is_some() {
                    return None;
                }
                let (h, w, nf) = (
                    be16(seg, 1)? as u64,
                    be16(seg, 3)? as u64,
                    *seg.get(5)? as usize,
                );
                let precision = *seg.first()?;
                let supported = match mode {
                    0xc0 => precision == 8,
                    0xc3 | 0xcb => (2..=16).contains(&precision),
                    _ => matches!(precision, 8 | 12),
                };
                if !supported
                    || w == 0
                    || h == 0
                    || w * h > 220_000_000
                    || nf == 0
                    || nf > 4
                    || seg.len() != 6 + 3 * nf
                {
                    return None;
                }
                for k in 0..nf {
                    let (c, sm, tq) = (
                        *seg.get(6 + 3 * k)?,
                        *seg.get(7 + 3 * k)?,
                        *seg.get(8 + 3 * k)?,
                    );
                    let (hs, vs) = (sm >> 4, sm & 15);
                    if hs == 0
                        || hs > 4
                        || vs == 0
                        || vs > 4
                        || tq > 3
                        || comps.get(..k)?.contains(&c)
                    {
                        return None;
                    }
                    *comps.get_mut(k)? = c;
                }
                nf_opt = Some(nf as u8);
            }
            0xC4 => {
                dht(seg)?;
                ht = true;
            }
            0xDB => {
                dqt(seg)?;
                qt = true;
            }
            0xDD => {
                if seg.len() != 2 {
                    return None;
                }
            }
            0xcc => {
                if seg.is_empty()
                    || seg.len() % 2 != 0
                    || seg.chunks_exact(2).any(|x| {
                        x[0] >> 4 > 1
                            || x[0] & 15 > 3
                            || if x[0] < 16 {
                                x[1] & 15 > x[1] >> 4
                            } else {
                                x[1] > 63
                            }
                    })
                {
                    return None;
                }
            }
            0xef if seg.starts_with(b"APATEJ") => return None,
            0xE0..=0xEF | 0xFE => {}
            _ => return None,
        }
    }
    None
}

// Only on explicit request. Walk full marker lengths and entropy scans, so
// EOI bytes in Exif thumbnails or comments never truncate the primary image.
// Omit XMP motion offsets and MPF image indexes that would now point past EOF.
pub(super) fn primary_jpeg(b: &[u8]) -> Option<Vec<u8>> {
    if !b.starts_with(&[0xff, 0xd8]) || b.len() > MAX_BYTES {
        return None;
    }
    let (scan, end) = jpeg(b, true)?;
    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&b[..2]);
    let mut at = 2;
    while at < scan {
        let start = at;
        while *b.get(at)? == 0xff {
            at += 1;
        }
        let marker = *b.get(at)?;
        at += 1;
        let next = at.checked_add(be16(b, at)?)?;
        let data = b.get(at + 2..next)?;
        let auxiliary = (marker == 0xe2 && data.starts_with(b"MPF\0"))
            || (marker == 0xe1 && data.starts_with(b"http://ns.adobe.com/"));
        if !auxiliary {
            out.extend_from_slice(&b[start..next]);
        }
        at = next;
    }
    out.extend_from_slice(&b[scan..end]);
    Some(out)
}

fn subblocks(b: &[u8], i: &mut usize) -> Option<usize> {
    let mut total = 0usize;
    loop {
        let n = *b.get(*i)? as usize;
        *i += 1;
        if n == 0 {
            return Some(total);
        }
        *i = (*i).checked_add(n)?;
        b.get(..*i)?;
        total += n;
    }
}

fn gif(b: &[u8]) -> Option<usize> {
    let v89 = b.starts_with(b"GIF89a");
    let (w, h, packed) = (le16(b, 6)?, le16(b, 8)?, *b.get(10)?);
    if w == 0 || h == 0 || (w as u64) * (h as u64) > MAX_PIXELS {
        return None;
    }
    let mut i = 13usize;
    if packed & 0x80 != 0 {
        i += 3usize << ((packed & 7) + 1);
        b.get(..i)?;
    }
    let (mut frames, mut pixels) = (0usize, 0u64);
    loop {
        let tag = *b.get(i)?;
        i += 1;
        match tag {
            0x3B => {
                if frames == 0 || i != b.len() {
                    return None;
                }
                return Some(i - 1);
            }
            0x2C => {
                let (l, t, fw, fh, pk) = (
                    le16(b, i)?,
                    le16(b, i + 2)?,
                    le16(b, i + 4)?,
                    le16(b, i + 6)?,
                    *b.get(i + 8)?,
                );
                i += 9;
                if fw == 0
                    || fh == 0
                    || l + fw > w
                    || t + fh > h
                    || pk & 0x18 != 0
                    || ((packed & 0x80) == 0 && (pk & 0x80) == 0)
                {
                    return None;
                }
                pixels = pixels.checked_add((fw as u64) * (fh as u64))?;
                frames += 1;
                if pixels > MAX_TOTAL_PIXELS
                    || frames > MAX_FRAMES
                    || frames as u64 * w as u64 * h as u64 > 256_000_000
                {
                    return None;
                }
                if pk & 0x80 != 0 {
                    i += 3usize << ((pk & 7) + 1);
                    b.get(..i)?;
                }
                if !(2u8..=8).contains(b.get(i)?) {
                    return None;
                }
                i += 1;
                if subblocks(b, &mut i)? == 0 {
                    return None;
                }
            }
            0x21 => {
                if !v89 {
                    return None;
                }
                let label = *b.get(i)?;
                i += 1;
                match label {
                    0xF9 => {
                        let g = b.get(i..i + 6)?;
                        if *g.first()? != 4 || *g.get(5)? != 0 || (*g.get(1)? & 0xE0) != 0 {
                            return None;
                        }
                        i += 6;
                    }
                    0xFE => {
                        subblocks(b, &mut i)?;
                    }
                    0x01 => {
                        let hdr = b.get(i..i + 13)?;
                        if *hdr.first()? != 12 {
                            return None;
                        }
                        i += 13;
                        subblocks(b, &mut i)?;
                    }
                    0xFF => {
                        if *b.get(i)? != 11 {
                            return None;
                        }
                        let id = b.get(i + 1..i + 12)?;
                        i += 12;
                        if id == b"APATEC20001" || id == b"APATEEND001" {
                            return None;
                        }
                        subblocks(b, &mut i)?;
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::insertion;
    #[test]
    fn jpeg_cover() {
        let j: [u8; 34] = [
            0xFF, 0xD8, 0xFF, 0xC0, 0, 0x0B, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1,
            0, 0, 0x3F, 0, 0x12, 0xFF, 0, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD9,
        ];
        assert!(insertion(&j).is_none()); // missing quantization and Huffman tables
        let mut a = vec![0xFFu8, 0xD8, 0xFF, 0xEF, 0, 2];
        a.extend_from_slice(j.get(2..).unwrap_or(&[]));
        assert!(insertion(&a).is_none());
        let mut t = j.to_vec();
        t.push(0);
        assert!(insertion(&t).is_none());
    }
    #[test]
    fn gif_cover() {
        let g: [u8; 54] = [
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 2, 0, 2, 0, 0x80, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF,
            0x21, 0xFF, 0x0B, 0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2E, 0x30, 3,
            1, 0, 0, 0, 0x2C, 0, 0, 0, 0, 2, 0, 2, 0, 0, 2, 2, 0x4C, 1, 0, 0x3B,
        ];
        assert_eq!(insertion(&g), Some(53));
        let mut a = g.to_vec();
        if let Some(s) = a.get_mut(22..33) {
            s.copy_from_slice(b"APATEC20001");
        }
        assert!(insertion(&a).is_none());
        let mut t = g.to_vec();
        t.push(0);
        assert!(insertion(&t).is_none());
    }
}
