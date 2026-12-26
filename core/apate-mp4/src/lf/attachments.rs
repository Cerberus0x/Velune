//! Public, named, uncompressed attachments only. Reconstruct the accepted
//! cover on read and compare every generated field, including size and index.
use super::*;
const ATTACH: u32 = 0x1941a469;
const SEEK: u32 = 0x114d9b74;
const VOID: u32 = 0xec;
fn vint(n: u64) -> [u8; 8] {
    (n | (1u64 << 56)).to_be_bytes()
}
fn elem(b: &[u8], p: usize) -> Result<(u32, usize, usize)> {
    let read = |i: usize, id: bool| -> Result<(u64, usize)> {
        let h = *b.get(i).ok_or_else(bad)?;
        let w = h.leading_zeros() as usize + 1;
        if w > 8 || id && w > 4 {
            return Err(bad());
        }
        let mut n = if id {
            h as u64
        } else {
            (h & (255u16 >> w) as u8) as u64
        };
        for x in b.get(i + 1..i + w).ok_or_else(bad)? {
            n = n << 8 | *x as u64
        }
        if !id && n == (1u64 << (7 * w)) - 1 {
            return Err(bad());
        }
        Ok((n, i + w))
    };
    let (tag, i) = read(p, true)?;
    let (n, body) = read(i, false)?;
    let end = body
        .checked_add(usize::try_from(n).map_err(|_| bad())?)
        .ok_or_else(bad)?;
    Ok((tag as u32, body, end))
}
fn segment(b: &[u8], total: u64) -> Result<usize> {
    let (id, start, end) = elem(b, 0)?;
    if id != 0x1a45dfa3
        || end > 256
        || !b
            .get(start..end)
            .ok_or_else(bad)?
            .windows(11)
            .any(|x| x == b"\x42\x82\x88matroska")
    {
        return Err(bad());
    }
    let (id, body, last) = elem(b, end)?;
    if id != 0x18538067 || body != end + 12 || last as u64 != total {
        return Err(bad());
    }
    Ok(body)
}
fn mkv_header(n: u64) -> Vec<u8> {
    let fields =
        b"\x46\x6e\x8cbackup.apate\x46\x60\x98application/octet-stream\x46\xae\x81\x01\x46\x5c";
    let size = fields.len() as u64 + 8 + n;
    let mut v = ATTACH.to_be_bytes().to_vec();
    v.extend(vint(10 + size));
    v.extend([0x61, 0xa7]);
    v.extend(vint(size));
    v.extend(fields);
    v.extend(vint(n));
    v
}
// Keep all media offsets. Extend the initial SeekHead into FFmpeg's
// zero-filled Void and regenerate its CRC. Undo exactly this change on read.
fn index(b: &mut [u8], s: usize, offset: u64, undo: bool) -> Result<()> {
    let (id, body, end) = elem(b, s)?;
    if id != SEEK || body != s + 5 || end > b.len() || end <= body {
        return Err(bad());
    }
    let has_crc = b.get(body..body + 2) == Some(b"\xbf\x84");
    let entries = body + if has_crc { 6 } else { 0 };
    if entries >= end {
        return Err(bad());
    }
    let mut cursor = entries;
    while cursor < end {
        let (tag, start, stop) = elem(b, cursor)?;
        if tag != 0x4dbb || stop <= start || stop > end {
            return Err(bad());
        }
        cursor = stop;
    }
    let (id, vs, ve) = elem(b, end)?;
    if id != VOID || vs != end + 9 || ve > b.len() || b[vs..ve].iter().any(|x| *x != 0) {
        return Err(bad());
    }
    let crc = |d: &[u8]| {
        let mut v = !0u32;
        for x in d {
            v ^= *x as u32;
            for _ in 0..8 {
                v = (v >> 1) ^ if v & 1 == 1 { 0xedb88320 } else { 0 };
            }
        }
        (!v).to_le_bytes()
    };
    if has_crc && b[body + 2..body + 6] != crc(&b[entries..end]) {
        return Err(bad());
    }
    let mut entry = b"\x4d\xbb\x92\x53\xab\x84\x19\x41\xa4\x69\x53\xac\x88".to_vec();
    entry.extend(offset.to_be_bytes());
    let stop = if undo {
        end.checked_sub(entry.len())
            .filter(|x| *x >= entries)
            .ok_or_else(bad)?
    } else {
        end
    };
    if undo && b[stop..end] != entry
        || b[entries..stop]
            .windows(4)
            .any(|x| x == ATTACH.to_be_bytes())
    {
        return Err(bad());
    }
    let next = if undo { stop } else { end + entry.len() };
    if next + 9 > ve || next - body >= 127 {
        return Err(bad());
    }
    if !undo {
        b[end..next].copy_from_slice(&entry)
    }
    b[next..ve].fill(0);
    b[next] = 0xec;
    b[next + 1..next + 9].copy_from_slice(&vint((ve - next - 9) as u64));
    b[body - 1] = 128 + (next - body) as u8;
    if has_crc {
        let checksum = crc(&b[entries..next]);
        b[body + 2..body + 6].copy_from_slice(&checksum);
    }
    Ok(())
}
fn mkv(b: &[u8], total: u64) -> Result<(usize, usize)> {
    let s = segment(b, total)?;
    let mut p = s;
    let mut flags = 0;
    for _ in 0..65536 {
        if p as u64 == total {
            break;
        }
        let (id, body, end) = elem(b, p)?;
        if id == ATTACH && end as u64 == total {
            break;
        }
        if end > b.len() || end <= body {
            return Err(bad());
        }
        match id {
            SEEK if p == s => {}
            VOID | 0x1254c367 | 0x1c53bb6b | 0x1043a770 => {}
            0x1549a966 if flags & 1 == 0 => flags |= 1,
            0x1654ae6b if flags & 2 == 0 => flags |= 2,
            0x1f43b675 => flags |= 4,
            _ => return Err(bad()),
        }
        p = end;
    }
    if flags != 7 || p as u64 != total && elem(b, p)?.0 != ATTACH {
        return Err(bad());
    }
    Ok((s, p))
}
fn unsupported() -> ApateError {
    ApateError::unsupported(
        "lf_public_pdf",
        "Choose an unsigned, simple PDF with a classic cross-reference table",
    )
}
const NOTE: &[u8] = b"\n%Apate-public-attachment-v1\n";
// Deliberately narrow classic PDF subset. No encrypted, signed, incremental,
// interactive or pre-attached documents. Preserve the prior revision intact.
fn pdf(mut b: Vec<u8>, n: u64) -> Result<Plan> {
    let t = std::str::from_utf8(&b).map_err(|_| unsupported())?;
    if !t.starts_with("%PDF-1.")
        || !t.is_ascii()
        || [
            "/Sig",
            "/ByteRange",
            "/Encrypt",
            "/Prev",
            "/Names",
            "/EmbeddedFile",
            "/AcroForm",
            "/JavaScript",
            "/OpenAction",
            "/Launch",
            "/XRefStm",
            "#",
            "%Apate-",
        ]
        .iter()
        .any(|w| t.contains(w))
    {
        return Err(unsupported());
    }
    let (base, x) = t
        .strip_suffix("\n%%EOF\n")
        .and_then(|s| s.rsplit_once("\nstartxref\n"))
        .ok_or_else(unsupported)?;
    let x = x.parse::<usize>().map_err(|_| bad())?;
    let (entries, trailer) = base
        .get(x..)
        .and_then(|s| s.strip_prefix("xref\n0 "))
        .and_then(|s| s.split_once("trailer\n"))
        .ok_or_else(unsupported)?;
    let mut lines = entries.lines();
    let count = lines
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|k| (4..=65535).contains(k))
        .ok_or_else(bad)?;
    if trailer != format!("<< /Size {count} /Root 1 0 R >>")
        || lines.next() != Some("0000000000 65535 f ")
    {
        return Err(unsupported());
    }
    let mut prev = 0;
    for i in 1..count {
        let at = lines
            .next()
            .and_then(|s| s.strip_suffix(" 00000 n "))
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(bad)?;
        let obj = t.get(at..x).ok_or_else(bad)?;
        if at <= prev
            || !obj.starts_with(&format!("{i} 0 obj\n"))
            || i == 1 && !obj.starts_with("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
            || i == 2 && !obj.starts_with("2 0 obj\n<< /Type /Pages ")
        {
            return Err(unsupported());
        }
        prev = at;
    }
    if lines.next().is_some() || !t.contains("/Type /Page ") {
        return Err(bad());
    }
    let old = b.len();
    b.extend(NOTE);
    let root = b.len();
    b.extend(format!("1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(backup.apate) {count} 0 R] >> >> >>\nendobj\n").as_bytes());
    let file = b.len();
    let stream = count + 1;
    b.extend(format!("{count} 0 obj\n<< /Type /Filespec /F (backup.apate) /EF << /F {stream} 0 R >> >>\nendobj\n").as_bytes());
    let data = b.len();
    b.extend(format!("{stream} 0 obj\n<< /Type /EmbeddedFile /Length {n} >>\nstream\n").as_bytes());
    let mut tail = b"\nendstream\nendobj\n".to_vec();
    let off = b.len() as u64 + n + tail.len() as u64;
    tail.extend(format!("xref\n1 1\n{root:010} 00000 n \n{count} 2\n{file:010} 00000 n \n{data:010} 00000 n \ntrailer\n<< /Size {} /Root 1 0 R /Prev {x} /ApateBase {old} /ApateLength {n} >>\nstartxref\n{off}\n%%EOF\n",count+2).as_bytes());
    Ok(Plan::new(b, tail, n, n, 0))
}
pub(super) fn build(f: Format, mut b: Vec<u8>, n: u64) -> Result<Plan> {
    if b.len() as u64 > PUBLIC_MAX - 2048 {
        return Err(limit());
    }
    if f == Format::Pdf {
        return pdf(b, n);
    }
    let (s, p) = mkv(&b, b.len() as u64)?;
    if p != b.len() {
        return Err(bad());
    }
    index(&mut b, s, (p - s) as u64, false)?;
    b.extend(mkv_header(n));
    let size = vint((b.len() - s) as u64 + n);
    b[s - 8..s].copy_from_slice(&size);
    Ok(Plan::new(b, vec![], n, n, 0))
}
pub(super) fn recover(f: Format, r: &dyn RandomReadAt, c: &CancelToken) -> Result<(Vec<u8>, u64)> {
    if f == Format::Pdf {
        let n = r.len().min(256);
        let tail = bytes(r, r.len() - n, n, c)?;
        let marker = b"/ApateBase ";
        let pos = tail
            .windows(marker.len())
            .rposition(|x| x == marker)
            .ok_or_else(missing)?;
        let fields = std::str::from_utf8(&tail[pos + marker.len()..]).map_err(|_| bad())?;
        let (base, n) = fields.split_once(" /ApateLength ").ok_or_else(bad)?;
        return Ok((
            bytes(r, 0, base.parse().map_err(|_| bad())?, c)?,
            n.split_once(' ')
                .ok_or_else(bad)?
                .0
                .parse()
                .map_err(|_| bad())?,
        ));
    }
    // Allow room to recognize the attachment at the exact public limit.
    let mut b = vec![0; r.len().min(PUBLIC_MAX + 12) as usize];
    read_blocks(r, 0, &mut b, c)?;
    let (s, p) = mkv(&b, r.len())?;
    if p as u64 > PUBLIC_MAX {
        return Err(limit());
    }
    if p as u64 == r.len() {
        return Err(missing());
    }
    let n = r
        .len()
        .checked_sub((p + mkv_header(0).len()) as u64)
        .ok_or_else(bad)?;
    b.truncate(p);
    index(&mut b, s, (p - s) as u64, true)?;
    b[s - 8..s].copy_from_slice(&vint((p - s) as u64));
    Ok((b, n))
}
