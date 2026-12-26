//! Bounded structural preflight for video covers, including self-contained movie fragments.
//! Codec playback remains a separate, external check. Never read mdat here.
use apate_core::{ApateError, CancelToken, RandomReadAt};

#[derive(Clone, Copy)]
struct Region {
    kind: [u8; 4],
    start: u64,
    end: u64,
}

fn invalid() -> ApateError {
    ApateError::corrupt("lf_media", "Invalid MP4 media structure")
}

struct Reader<'a> {
    source: &'a dyn RandomReadAt,
    cancel: &'a CancelToken,
    remaining: usize,
    sample_budget: u64,
}

impl Reader<'_> {
    fn bytes<const N: usize>(&self, r: Region, delta: u64) -> Result<[u8; N], ApateError> {
        self.cancel.check()?;
        let pos = r.start.checked_add(delta).ok_or_else(invalid)?;
        if pos > r.end || r.end - pos < N as u64 {
            return Err(invalid());
        }
        let mut b = [0; N];
        self.source.read_exact_at(pos, &mut b)?;
        Ok(b)
    }
    fn number(&self, r: Region, delta: u64) -> Result<u32, ApateError> {
        Ok(u32::from_be_bytes(self.bytes(r, delta)?))
    }
    // Fixed nesting depth at the call sites. Unknown leaf contents are skipped.
    fn children(&mut self, r: Region, delta: u64) -> Result<Vec<Region>, ApateError> {
        let mut at = r
            .start
            .checked_add(delta)
            .filter(|p| *p <= r.end)
            .ok_or_else(invalid)?;
        let mut out = Vec::new();
        while at < r.end {
            self.remaining = self.remaining.checked_sub(1).ok_or_else(|| {
                ApateError::resource_limit("lf_nested_boxes", "Too many media boxes", None)
            })?;
            let item = Region { start: at, ..r };
            let kind = self.bytes(item, 4)?;
            let (size, h) = match self.number(item, 0)? {
                1 => (u64::from_be_bytes(self.bytes(item, 8)?), 16),
                0..=7 => return Err(invalid()),
                n => (u64::from(n), 8),
            };
            if size < h || size > r.end - at {
                return Err(invalid());
            }
            out.push(Region {
                kind,
                start: at + h,
                end: at + size,
            });
            at += size;
        }
        Ok(out)
    }
    fn table(&self, r: Region, width: u64) -> Result<u32, ApateError> {
        let n = self.number(r, 4)?;
        if n == 0 || r.end - r.start != 8 + u64::from(n) * width {
            return Err(invalid());
        }
        Ok(n)
    }
    fn video(
        &mut self,
        trak: Region,
        media: &[(u64, u64)],
        fragmented: bool,
    ) -> Result<Option<u32>, ApateError> {
        let track = self.children(trak, 0)?;
        let mdia = self.children(one(&track, b"mdia")?, 0)?;
        if self.bytes::<4>(one(&mdia, b"hdlr")?, 8)? != *b"vide" {
            return Ok(None);
        }
        let tkhd = one(&track, b"tkhd")?;
        let header = self.bytes::<80>(tkhd, 0)?;
        let track_id = self.number(
            tkhd,
            match header[0] {
                0 => 12,
                1 => 20,
                _ => return Err(invalid()),
            },
        )?;
        if track_id == 0 {
            return Err(invalid());
        }
        self.bytes::<24>(one(&mdia, b"mdhd")?, 0)?;
        let minf = self.children(one(&mdia, b"minf")?, 0)?;
        let table = self.children(one(&minf, b"stbl")?, 0)?;
        let desc = one(&table, b"stsd")?;
        if self.number(desc, 4)? != 1 {
            return Err(invalid());
        }
        let entries = self.children(desc, 8)?;
        if entries.len() != 1 {
            return Err(invalid());
        }
        let video = entries[0];
        let (config, min_size) = match &video.kind {
            b"avc1" | b"avc3" => (b"avcC", 7),
            b"mp4v" => (b"esds", 8),
            b"hvc1" | b"hev1" | b"dvhe" | b"dvh1" => (b"hvcC", 23),
            b"av01" => (b"av1C", 4),
            b"vp09" | b"vp08" => (b"vpcC", 8),
            // These QuickTime entries carry the configuration in each frame.
            b"jpeg" | b"mjpa" | b"mjpb" | b"apco" | b"apcs" | b"apcn" | b"apch" | b"ap4h"
            | b"ap4x" => (b"    ", 0),
            _ => {
                return Err(ApateError::unsupported(
                    "lf_codec",
                    "Unsupported MP4 video sample entry",
                ))
            }
        };
        let dims = self.bytes::<4>(video, 24)?;
        if dims[..2] == [0, 0] || dims[2..] == [0, 0] {
            return Err(invalid());
        }
        if video.end - video.start < 78 {
            return Err(invalid());
        }
        if min_size != 0 {
            let extra = self.children(video, 78)?;
            let codec = one(&extra, config)?;
            if codec.end - codec.start < min_size
                || (matches!(config, b"avcC" | b"hvcC") && self.bytes::<1>(codec, 0)? != [1])
                || (config == b"av1C" && self.bytes::<1>(codec, 0)? != [0x81])
            {
                return Err(invalid());
            }
        }
        let times = one(&table, b"stts")?;
        if fragmented && self.number(times, 4)? == 0 {
            for tag in [b"stts", b"stsc", b"stco"] {
                let row = one(&table, tag)?;
                if row.end - row.start != 8 || self.number(row, 4)? != 0 {
                    return Err(invalid());
                }
            }
            let sizes = one(&table, b"stsz")?;
            if sizes.end - sizes.start != 12 || self.number(sizes, 8)? != 0 {
                return Err(invalid());
            }
            return Ok(Some(track_id));
        }
        self.table(times, 8)?;
        let mapping = one(&table, b"stsc")?;
        self.table(mapping, 12)?;
        if self.number(mapping, 8)? != 1
            || self.number(mapping, 12)? == 0
            || self.number(mapping, 16)? != 1
        {
            return Err(invalid());
        }
        let sizes = one(&table, b"stsz")?;
        let uniform = self.number(sizes, 4)?;
        let count = self.number(sizes, 8)?;
        let width = if uniform == 0 { 4 } else { 0 };
        if count == 0 || sizes.end - sizes.start != 12 + width * u64::from(count) {
            return Err(invalid());
        }
        let first = if uniform == 0 {
            self.number(sizes, 12)?
        } else {
            uniform
        };
        let mut offsets = table
            .iter()
            .filter(|x| matches!(&x.kind, b"stco" | b"co64"));
        let offset = *offsets.next().ok_or_else(invalid)?;
        if offsets.next().is_some() {
            return Err(invalid());
        }
        let start = if &offset.kind == b"stco" {
            self.table(offset, 4)?;
            u64::from(self.number(offset, 8)?)
        } else {
            self.table(offset, 8)?;
            u64::from_be_bytes(self.bytes(offset, 8)?)
        };
        if first == 0 || !contains(media, start, u64::from(first)) {
            return Err(invalid());
        }
        Ok(Some(track_id))
    }

    // Restrict fragment support to explicit local data offsets. Never assume an
    // unmarked range, a remote reference or trailing encrypted bytes are video.
    fn fragment(
        &mut self,
        moof: (u64, u64, u64),
        media: &[(u64, u64)],
        tracks: &std::collections::BTreeMap<u32, u32>,
    ) -> Result<bool, ApateError> {
        let children = self.children(
            Region {
                kind: *b"moof",
                start: moof.1,
                end: moof.2,
            },
            0,
        )?;
        self.number(one(&children, b"mfhd")?, 4)?;
        let mut video = false;
        let mut traf = false;
        for part in children.iter().filter(|r| &r.kind == b"traf") {
            traf = true;
            let fields = self.children(*part, 0)?;
            let header = one(&fields, b"tfhd")?;
            let track = self.number(header, 4)?;
            let Some(&default_size) = tracks.get(&track) else {
                continue;
            };
            let flags = self.number(header, 0)?;
            if flags & !0x02003b != 0 {
                return Err(invalid());
            }
            let mut pos = 8;
            let base = if flags & 1 != 0 {
                pos += 8;
                u64::from_be_bytes(self.bytes(header, 8)?)
            } else {
                moof.0
            };
            if flags & 2 != 0 {
                if self.number(header, pos)? != 1 {
                    return Err(invalid());
                }
                pos += 4;
            }
            if flags & 8 != 0 {
                pos += 4;
            }
            let default = if flags & 16 != 0 {
                let n = self.number(header, pos)?;
                pos += 4;
                n
            } else {
                default_size
            };
            if flags & 32 != 0 {
                pos += 4;
            }
            if header.end - header.start != pos {
                return Err(invalid());
            }
            let mut any = false;
            for run in fields.iter().filter(|r| &r.kind == b"trun") {
                any = true;
                let f = self.number(*run, 0)?;
                let count = u64::from(self.number(*run, 4)?);
                if count == 0 || f & 1 == 0 || f & !0x01000f05 != 0 {
                    return Err(invalid());
                }
                let off = self.number(*run, 8)? as i32;
                let start = base
                    .checked_add_signed(i64::from(off))
                    .ok_or_else(invalid)?;
                let records = if f & 4 != 0 { 16 } else { 12 };
                let stride = u64::from((f & 0xf00).count_ones()) * 4;
                if run.end - run.start != records + count * stride {
                    return Err(invalid());
                }
                self.sample_budget = self.sample_budget.checked_sub(count).ok_or_else(invalid)?;
                let need = if f & 0x200 != 0 {
                    let size_offset = if f & 0x100 != 0 { 4 } else { 0 };
                    let mut buf = [0u8; 8192];
                    let mut next = run.start + records;
                    let mut total = 0u64;
                    while next < run.end {
                        self.cancel.check()?;
                        let n = (run.end - next).min((8192 / stride) * stride) as usize;
                        self.source.read_exact_at(next, &mut buf[..n])?;
                        for sample in buf[..n].chunks_exact(stride as usize) {
                            let size = u32::from_be_bytes(
                                sample[size_offset..size_offset + 4]
                                    .try_into()
                                    .map_err(|_| invalid())?,
                            );
                            if size == 0 {
                                return Err(invalid());
                            }
                            total += u64::from(size);
                        }
                        next += n as u64;
                    }
                    total
                } else {
                    u64::from(default) * count
                };
                if need == 0 || start < moof.2 || !contains(media, start, need) {
                    return Err(invalid());
                }
                video = true;
            }
            if !any {
                return Err(invalid());
            }
        }
        if !traf {
            return Err(invalid());
        }
        Ok(video)
    }
}

fn contains(media: &[(u64, u64)], start: u64, len: u64) -> bool {
    let index = media.partition_point(|&(_, end)| end <= start);
    media
        .get(index)
        .is_some_and(|&(s, e)| s <= start && len <= e - start)
}

fn one(list: &[Region], kind: &[u8; 4]) -> Result<Region, ApateError> {
    let mut matches = list.iter().filter(|r| &r.kind == kind);
    let found = matches.next().ok_or_else(invalid)?;
    if matches.next().is_some() {
        return Err(invalid());
    }
    Ok(*found)
}

pub(super) fn validate(
    source: &dyn RandomReadAt,
    movie: (u64, u64),
    media: &[(u64, u64)],
    fragments: &[(u64, u64, u64)],
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let mut r = Reader {
        source,
        cancel,
        remaining: 16384,
        sample_budget: 2_000_000,
    };
    let boxes = r.children(
        Region {
            kind: *b"moov",
            start: movie.0,
            end: movie.1,
        },
        0,
    )?;
    r.bytes::<100>(one(&boxes, b"mvhd")?, 0)?;
    let mut ids = std::collections::BTreeSet::new();
    for t in boxes.iter().filter(|r| &r.kind == b"trak") {
        if let Some(id) = r.video(*t, media, !fragments.is_empty())? {
            if !ids.insert(id) {
                return Err(invalid());
            }
        }
    }
    if ids.is_empty() || media.is_empty() {
        return Err(invalid());
    }
    if !fragments.is_empty() {
        let mut tracks = std::collections::BTreeMap::new();
        for item in r.children(one(&boxes, b"mvex")?, 0)? {
            if &item.kind != b"trex" {
                continue;
            }
            let id = r.number(item, 4)?;
            if ids.contains(&id)
                && (item.end - item.start != 24
                    || r.number(item, 8)? != 1
                    || tracks.insert(id, r.number(item, 16)?).is_some())
            {
                return Err(invalid());
            }
        }
        if tracks.len() != ids.len() {
            return Err(invalid());
        }
        let mut video = false;
        for &fragment in fragments {
            video |= r.fragment(fragment, media, &tracks)?;
        }
        if !video {
            return Err(invalid());
        }
    }
    Ok(())
}
