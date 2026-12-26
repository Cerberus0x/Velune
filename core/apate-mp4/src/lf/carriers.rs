//! Bounded, opt-in public containers. No credential processing here.
//! Images use a canonical sequence of segments, attachments a contiguous view.
//! Never scan arbitrary payload bytes for fallback signatures.
use apate_core::{
    lf_stream, ApateError, ArchiveTargetSink, CancelToken, ProgressEvent, ProgressSink,
    RandomReadAt,
};
use std::sync::Arc;
#[path = "attachments.rs"]
mod attachments;
#[path = "images.rs"]
mod images;

type Result<T> = std::result::Result<T, ApateError>;
fn bad() -> ApateError {
    ApateError::corrupt("lf_container", "Invalid or changed public container")
}
fn missing() -> ApateError {
    ApateError::no_apate_payload(
        "lf_missing",
        "No supported backup found. Try the original .apate copy.",
    )
}
fn limit() -> ApateError {
    ApateError::resource_limit("lf_profile", "Outside this experimental profile", None)
}
const PUBLIC_MAX: u64 = 32 << 20;
const DATA_MAX: u64 = 128 << 20;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Gif,
    Mkv,
    Pdf,
}
impl Format {
    pub fn detect(b: &[u8; 8]) -> Option<Self> {
        if b.starts_with(&[255, 216, 255]) {
            Some(Self::Jpeg)
        } else if b.starts_with(b"GIF89a") || b.starts_with(b"GIF87a") {
            Some(Self::Gif)
        } else if b.starts_with(&[26, 69, 223, 163]) {
            Some(Self::Mkv)
        } else if b.starts_with(b"%PDF-") {
            Some(Self::Pdf)
        } else {
            None
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Gif => "gif",
            Self::Mkv => "mkv",
            Self::Pdf => "pdf",
        }
    }
}
const BLOCK: usize = 64 * 1024;
fn read_blocks(r: &dyn RandomReadAt, mut pos: u64, dst: &mut [u8], c: &CancelToken) -> Result<()> {
    for chunk in dst.chunks_mut(BLOCK) {
        c.check()?;
        r.read_exact_at(pos, chunk)?;
        pos += chunk.len() as u64;
    }
    c.check()
}
fn emit(sink: &mut dyn ArchiveTargetSink, data: &[u8], c: &CancelToken) -> Result<()> {
    for chunk in data.chunks(BLOCK) {
        c.check()?;
        sink.write_all(chunk)?;
    }
    c.check()
}
fn check_bytes(r: &dyn RandomReadAt, mut pos: u64, expected: &[u8], c: &CancelToken) -> Result<()> {
    let mut buf = [0; BLOCK];
    for chunk in expected.chunks(BLOCK) {
        c.check()?;
        r.read_exact_at(pos, &mut buf[..chunk.len()])?;
        if &buf[..chunk.len()] != chunk {
            return Err(bad());
        }
        pos += chunk.len() as u64;
    }
    c.check()
}
fn bytes(r: &dyn RandomReadAt, pos: u64, n: u64, c: &CancelToken) -> Result<Vec<u8>> {
    if n > PUBLIC_MAX || pos > r.len() || n > r.len() - pos {
        return Err(limit());
    }
    let mut b = vec![0; n as usize];
    read_blocks(r, pos, &mut b, c)?;
    Ok(b)
}
#[derive(Clone, Copy)]
struct Blocks {
    start: u64,
    n: u64,
    width: u64,
    overhead: u64,
}
impl Blocks {
    fn span(self) -> u64 {
        self.n + self.n.div_ceil(self.width) * self.overhead
    }
    fn offset(self, p: u64) -> u64 {
        self.start + p + (p / self.width + 1) * self.overhead
    }
    fn header(self, p: u64) -> Vec<u8> {
        let size = (self.n - p).min(self.width);
        if self.overhead == 1 {
            return vec![size as u8];
        }
        let mut b = vec![255, 239];
        b.extend(((size + 14) as u16).to_be_bytes());
        b.extend(b"APATEJ02");
        b.extend(((p / self.width) as u32).to_be_bytes());
        b
    }
}
struct View {
    src: Arc<dyn RandomReadAt>,
    blocks: Blocks,
}
impl RandomReadAt for View {
    fn len(&self) -> u64 {
        self.blocks.n
    }
    fn read_exact_at(&self, mut p: u64, mut buf: &mut [u8]) -> Result<()> {
        let b = self.blocks;
        if p > b.n || buf.len() as u64 > b.n - p {
            return Err(bad());
        }
        // GIF sub-blocks are only 255 bytes. Batch host reads (especially
        // FileReaderSync and Android descriptors) without caching between calls.
        if b.overhead == 1 && buf.len() > 255 {
            let mut tmp = [0u8; 65536];
            while !buf.is_empty() {
                let n = buf.len().min(65000);
                let start = b.offset(p);
                let span = (b.offset(p + n as u64 - 1) - start + 1) as usize;
                self.src.read_exact_at(start, &mut tmp[..span])?;
                let mut done = 0;
                while done < n {
                    let len = (n - done).min((255 - p % 255) as usize);
                    let i = (b.offset(p) - start) as usize;
                    buf[done..done + len].copy_from_slice(&tmp[i..i + len]);
                    p += len as u64;
                    done += len;
                }
                buf = &mut buf[n..];
            }
            return Ok(());
        }
        while !buf.is_empty() {
            let size = (b.width - p % b.width).min(buf.len() as u64) as usize;
            let (head, tail) = buf.split_at_mut(size);
            self.src.read_exact_at(b.offset(p), head)?;
            p += size as u64;
            buf = tail;
        }
        Ok(())
    }
}
pub struct Plan {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    blocks: Blocks,
}
impl Plan {
    fn new(prefix: Vec<u8>, suffix: Vec<u8>, n: u64, width: u64, overhead: u64) -> Self {
        Self {
            blocks: Blocks {
                start: prefix.len() as u64,
                n,
                width,
                overhead,
            },
            prefix,
            suffix,
        }
    }
    pub fn size(&self) -> u64 {
        self.blocks.start + self.blocks.span() + self.suffix.len() as u64
    }
    pub fn write(
        &self,
        r: &dyn RandomReadAt,
        sink: &mut dyn ArchiveTargetSink,
        progress: &mut dyn ProgressSink,
        c: &CancelToken,
    ) -> Result<()> {
        let b = self.blocks;
        if r.len() != b.n {
            return Err(bad());
        }
        c.check()?;
        emit(sink, &self.prefix, c)?;
        if b.overhead == 0 {
            lf_stream::copy_range(r, 0, b.n, sink, progress, c)?;
        } else {
            let mut buf = vec![0; b.width as usize];
            let mut group = Vec::with_capacity(131072);
            let mut p = 0;
            while p < b.n {
                c.check()?;
                let take = (b.n - p).min(b.width) as usize;
                r.read_exact_at(p, &mut buf[..take])?;
                group.extend(b.header(p));
                group.extend(&buf[..take]);
                p += take as u64;
                if group.len() >= 65536 || p == b.n {
                    emit(sink, &group, c)?;
                    group.clear();
                    progress.on_progress(ProgressEvent {
                        bytes_done: p,
                        bytes_total: b.n,
                        items_done: 0,
                        items_total: 0,
                        current_object_id: None,
                    });
                }
            }
        }
        c.check()?;
        emit(sink, &self.suffix, c)
    }
    pub fn check(&self, r: &dyn RandomReadAt, c: &CancelToken) -> Result<()> {
        c.check()?;
        if r.len() != self.size() {
            return Err(bad());
        }
        // The public source limit excludes framing added by this plan.
        check_bytes(r, 0, &self.prefix, c)?;
        check_bytes(r, self.blocks.start + self.blocks.span(), &self.suffix, c)
    }
}
// Keep a leading JFIF/Exif segment first.
fn jpg_start(b: &[u8]) -> Result<usize> {
    if matches!(b.get(2..4), Some([255, 224 | 225])) {
        let n = u16::from_be_bytes(b.get(4..6).ok_or_else(bad)?.try_into().map_err(|_| bad())?)
            as usize;
        if n < 2 {
            return Err(bad());
        }
        Ok(4 + n)
    } else {
        Ok(2)
    }
}
// Keep loop metadata and frames first, so media probes need not cross
// the entire attachment to discover the animation. A final fixed-size
// application extension indexes the preceding data extension.
const END: &[u8] = b"\x21\xff\x0bAPATEEND001\x08";
fn gif_tail(r: &dyn RandomReadAt, c: &CancelToken) -> Result<usize> {
    let len = END.len() as u64 + 10;
    if r.len() < len {
        return Err(missing());
    }
    let footer = bytes(r, r.len() - len, len, c)?;
    if !footer.starts_with(END) || !footer.ends_with(&[0, 59]) {
        return Err(missing());
    }
    let at = u64::from_be_bytes(
        footer[END.len()..END.len() + 8]
            .try_into()
            .map_err(|_| bad())?,
    );
    if at > PUBLIC_MAX {
        return Err(limit());
    }
    Ok(at as usize)
}
fn build(f: Format, mut public: Vec<u8>, n: u64) -> Result<Plan> {
    if n == 0 || n > DATA_MAX || public.len() as u64 > PUBLIC_MAX {
        return Err(limit());
    }
    match f {
        Format::Mkv | Format::Pdf => attachments::build(f, public, n),
        Format::Gif | Format::Jpeg => {
            images::insertion(&public).ok_or_else(bad)?;
            let gif = f == Format::Gif;
            let at = if gif {
                public.len() - 1
            } else {
                jpg_start(&public)?
            };
            // Adding an application extension requires GIF89a. All image and
            // palette bytes remain unchanged. Readback compares this canonical header.
            if gif && public.starts_with(b"GIF87a") {
                public[4] = b'9';
            }
            if at > public.len() {
                return Err(bad());
            }
            let mut tail = public.split_off(at);
            if gif {
                public.extend(b"\x21\xff\x0bAPATEC20001\x08");
                tail = vec![0];
                tail.extend(END);
                tail.extend((at as u64).to_be_bytes());
                tail.extend([0, 59]);
            } else {
                public.extend(b"\xff\xef\x00\x12APATEJ01");
            }
            public.extend(n.to_be_bytes());
            Ok(if gif {
                Plan::new(public, tail, n, 255, 1)
            } else {
                Plan::new(public, tail, n, 65519, 16)
            })
        }
    }
}
/// Explicitly select the main picture of a compound JPEG. Never used on open.
pub fn still_jpeg_plan(cover: &dyn RandomReadAt, n: u64, c: &CancelToken) -> Result<Plan> {
    c.check()?;
    let b = bytes(cover, 0, cover.len(), c)?;
    let still = images::primary_jpeg(&b).ok_or_else(bad)?;
    drop(b);
    let p = build(Format::Jpeg, still, n)?;
    c.check()?;
    Ok(p)
}

pub fn plan(f: Format, cover: &dyn RandomReadAt, n: u64, c: &CancelToken) -> Result<Plan> {
    c.check()?;
    let b = bytes(cover, 0, cover.len(), c)?;
    let p = build(f, b, n)?;
    c.check()?;
    Ok(p)
}
pub fn open(f: Format, r: Arc<dyn RandomReadAt>, c: &CancelToken) -> Result<Arc<dyn RandomReadAt>> {
    c.check()?;
    if r.len() > DATA_MAX + PUBLIC_MAX + (2 << 20) {
        return Err(limit());
    }
    let (public, n) = match f {
        Format::Mkv | Format::Pdf => attachments::recover(f, r.as_ref(), c)?,
        Format::Jpeg | Format::Gif => {
            let gif = f == Format::Gif;
            let at = if gif {
                gif_tail(r.as_ref(), c)?
            } else {
                jpg_start(&bytes(r.as_ref(), 0, 6, c)?)?
            };
            let tag: &[u8] = if gif {
                b"\x21\xff\x0bAPATEC20001\x08"
            } else {
                b"\xff\xef\x00\x12APATEJ01"
            };
            let pos = (at + tag.len()) as u64;
            if pos + 8 > r.len() || bytes(r.as_ref(), at as u64, tag.len() as u64, c)? != tag {
                return Err(missing());
            }
            let mut len = [0; 8];
            r.read_exact_at(pos, &mut len)?;
            let n = u64::from_be_bytes(len);
            if n == 0 || n > DATA_MAX {
                return Err(limit());
            }
            let blocks = Blocks {
                start: pos + 8,
                n,
                width: if gif { 255 } else { 65519 },
                overhead: if gif { 1 } else { 16 },
            };
            let end = blocks.start + blocks.span() + if gif { END.len() as u64 + 10 } else { 0 };
            if end > r.len() || r.len() - end + at as u64 > PUBLIC_MAX {
                return Err(bad());
            }
            let mut original = bytes(r.as_ref(), 0, at as u64, c)?;
            original.extend(bytes(r.as_ref(), end, r.len() - end, c)?);
            (original, n)
        }
    };
    let plan = build(f, public, n)?;
    plan.check(r.as_ref(), c)?;
    let b = plan.blocks;
    if b.overhead == 1 {
        let mut buf = [0u8; 65536];
        let mut pos = b.start;
        let end = pos + b.span();
        while pos < end {
            c.check()?;
            let n = (end - pos).min(65536) as usize;
            r.read_exact_at(pos, &mut buf[..n])?;
            for i in (0..n).step_by(256) {
                if buf[i] as u64 != (end - pos - i as u64 - 1).min(255) {
                    return Err(bad());
                }
            }
            pos += n as u64;
        }
    } else if b.overhead > 0 {
        let mut p = 0;
        let mut scratch = [0u8; 16];
        while p < n {
            c.check()?;
            let head = b.header(p);
            r.read_exact_at(b.offset(p) - b.overhead, &mut scratch[..head.len()])?;
            if scratch[..head.len()] != head {
                return Err(bad());
            }
            p += b.width;
        }
    }
    Ok(Arc::new(View { src: r, blocks: b }))
}

#[cfg(test)]
mod boundary {
    use super::*;
    use apate_core::{CleanupReport, MemorySource, NoopProgress};
    #[derive(Default)]
    struct Bounded(Vec<u8>);
    impl ArchiveTargetSink for Bounded {
        fn write_all(&mut self, b: &[u8]) -> Result<()> {
            assert!(b.len() <= BLOCK);
            self.0.extend(b);
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
        fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>> {
            Ok(None)
        }
        fn abort_and_cleanup(&mut self) -> CleanupReport {
            CleanupReport::deleted()
        }
    }
    #[test]
    fn jpeg_two_full_segments_and_public_ranges() {
        let p = Plan::new(vec![7; BLOCK + 1], vec![5; BLOCK + 2], 131038, 65519, 16);
        let mut out = Bounded::default();
        let c = CancelToken::new();
        p.write(
            &MemorySource::new(vec![9; 131038]),
            &mut out,
            &mut NoopProgress,
            &c,
        )
        .unwrap();
        p.check(&MemorySource::new(out.0), &c).unwrap();
    }
    #[test]
    fn gif_full_public_limit_round_trip() {
        let mut gif=b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x21\xfe".to_vec();
        let mut left = PUBLIC_MAX as usize - gif.len() - 2;
        while left > 0 {
            let n = if left == 257 { 254 } else { 255.min(left - 1) };
            assert!(n > 0);
            gif.push(n as u8);
            gif.resize(gif.len() + n, 32);
            left -= n + 1;
        }
        gif.extend([0, 59]);
        assert_eq!(gif.len() as u64, PUBLIC_MAX);
        let c = CancelToken::new();
        let plan = plan(Format::Gif, &MemorySource::new(gif), 1, &c).unwrap();
        let mut out = Bounded::default();
        plan.write(
            &MemorySource::new(vec![42]),
            &mut out,
            &mut NoopProgress,
            &c,
        )
        .unwrap();
        let back = open(Format::Gif, Arc::new(MemorySource::new(out.0)), &c).unwrap();
        let mut b = [0];
        back.read_exact_at(0, &mut b).unwrap();
        assert_eq!(b, [42]);
    }
}
