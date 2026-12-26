//! Constrained public-cover wrapping for the web LF lab.
//!
//! The caller supplies an already verified standalone Safe V2 archive and one
//! public cover whose kind is declared explicitly. This module only frames and
//! verifies public bytes: it does not unlock or authenticate the archive, and
//! it never handles credentials, paths, networking, or logging.

use std::sync::Arc;

use apate_core::constants::SAFE_V2_MAGIC;
use apate_core::{
    lf_png, lf_stream, ApateError, ArchiveTargetSink, Budget, CancelToken, NoopProgress,
    PublicHeader, RandomReadAt,
};
use apate_mp4::lf::{
    self,
    carriers::{self, Format, Plan},
};

const MAX_COVER_BYTES: u64 = 32 << 20;
pub(crate) const MAX_VIDEO_BYTES: u64 = 128 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Jpg,
    Png,
    Gif,
    Mp4,
    Mov,
    Mkv,
    Pdf,
}

impl Kind {
    fn from_id(id: u32) -> Result<Self, ApateError> {
        match id {
            1 => Ok(Self::Jpg),
            2 => Ok(Self::Png),
            3 => Ok(Self::Gif),
            4 => Ok(Self::Mp4),
            5 => Ok(Self::Mov),
            6 => Ok(Self::Mkv),
            7 => Ok(Self::Pdf),
            _ => Err(ApateError::invalid_argument(
                "cover_kind_id",
                "Cover kind must be between 1 and 7",
            )),
        }
    }

    fn carrier(self) -> Option<Format> {
        match self {
            Self::Jpg => Some(Format::Jpeg),
            Self::Gif => Some(Format::Gif),
            Self::Mkv => Some(Format::Mkv),
            Self::Pdf => Some(Format::Pdf),
            Self::Png | Self::Mp4 | Self::Mov => None,
        }
    }
}

fn bad() -> ApateError {
    ApateError::corrupt("lf_layout", "Invalid or changed container layout")
}

fn overflow() -> ApateError {
    ApateError::out_of_bounds("cover_output_overflow", "Output length exceeds u64")
}

fn no_readback() -> ApateError {
    ApateError::corrupt("cover_readback_missing", "Target readback is unavailable")
}

fn detect_kind(source: &dyn RandomReadAt) -> Result<Kind, ApateError> {
    let sig = lf::prefix(source)?;
    if let Some(format) = Format::detect(&sig) {
        return Ok(match format {
            Format::Jpeg => Kind::Jpg,
            Format::Gif => Kind::Gif,
            Format::Mkv => Kind::Mkv,
            Format::Pdf => Kind::Pdf,
        });
    }
    if sig == lf::PNG {
        return Ok(Kind::Png);
    }
    if &sig[4..] == b"ftyp" {
        let mut brand = [0u8; 4];
        source.read_exact_at(
            if sig[..4] == 1u32.to_be_bytes() {
                16
            } else {
                8
            },
            &mut brand,
        )?;
        return Ok(if &brand == b"qt  " {
            Kind::Mov
        } else {
            Kind::Mp4
        });
    }
    Err(ApateError::unsupported(
        "lf_signature",
        "Unsupported synthetic cover",
    ))
}

fn mp4_size(
    cover: &dyn RandomReadAt,
    cover_len: u64,
    n: u64,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<u64, ApateError> {
    let validated = apate_mp4::validate_cover_mp4_for_wrap(cover, budget, cancel)?;
    if validated.mp4_box_count >= budget.max_mp4_top_level_boxes {
        return Err(ApateError::resource_limit(
            "lf_boxes",
            "Too many boxes",
            None,
        ));
    }
    if lf::tagged_offset(cover, budget, cancel)?.is_some() {
        return Err(bad());
    }
    let header_len = u64::try_from(lf::header(n)?.len()).map_err(|_| overflow())?;
    cover_len
        .checked_add(header_len)
        .and_then(|total| total.checked_add(n))
        .ok_or_else(overflow)
}

fn check_lengths(
    archive: &dyn RandomReadAt,
    cover: &dyn RandomReadAt,
    n: u64,
    cover_len: u64,
) -> Result<(), ApateError> {
    if archive.len() != n || cover.len() != cover_len {
        return Err(ApateError::source_changed(
            "cover_input_changed",
            "Input length changed while wrapping",
            None,
        ));
    }
    Ok(())
}

fn stage(
    kind_id: u32,
    archive: Arc<dyn RandomReadAt>,
    cover: Arc<dyn RandomReadAt>,
    sink: &mut dyn ArchiveTargetSink,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    cancel.check()?;
    budget.validate()?;
    // Choice 8 is the explicitly requested primary image of a compound JPG.
    let still = kind_id == 8;
    let kind = if still {
        Kind::Jpg
    } else {
        Kind::from_id(kind_id)?
    };
    let plan_for = |format, n| {
        if still {
            carriers::still_jpeg_plan(cover.as_ref(), n, cancel)
        } else {
            carriers::plan(format, cover.as_ref(), n, cancel)
        }
    };
    if !archive.can_seek() {
        return Err(ApateError::local_copy_required(
            "cover_archive_seek",
            "Archive must be seekable",
        ));
    }
    if !cover.can_seek() {
        return Err(ApateError::local_copy_required(
            "cover_source_seek",
            "Cover must be seekable",
        ));
    }

    let cover_len = cover.len();
    let limit = if matches!(kind, Kind::Mp4 | Kind::Mov) {
        MAX_VIDEO_BYTES
    } else {
        MAX_COVER_BYTES
    };
    if cover_len > limit {
        return Err(ApateError::resource_limit(
            "cover_size_limit",
            "Cover exceeds size limit",
            Some(limit),
        ));
    }
    if let Some(target_id) = sink.entity_id() {
        if archive.entity_id().as_ref() == Some(&target_id)
            || cover.entity_id().as_ref() == Some(&target_id)
        {
            return Err(ApateError::same_source_target(
                "cover_same_target",
                "Choose a new target",
            ));
        }
    }

    let n = archive.len();
    if lf::prefix(archive.as_ref())? != SAFE_V2_MAGIC {
        return Err(ApateError::unsupported(
            "archive_standalone",
            "Archive must be a standalone Apate container",
        ));
    }
    PublicHeader::parse_and_validate(archive.as_ref(), budget, cancel, true)?;

    if detect_kind(cover.as_ref())? != kind {
        return Err(bad());
    }

    let mut carrier: Option<(Format, Plan)> = None;
    let size = if let Some(format) = kind.carrier() {
        let plan = plan_for(format, n)?;
        let size = plan.size();
        carrier = Some((format, plan));
        size
    } else if kind == Kind::Png {
        lf_png::plan(cover.as_ref(), n, cancel)?
    } else {
        mp4_size(cover.as_ref(), cover_len, n, budget, cancel)?
    };
    cancel.check()?;

    let mut progress = NoopProgress;
    if let Some((_, plan)) = carrier.as_ref() {
        plan.write(archive.as_ref(), sink, &mut progress, cancel)?;
    } else if kind == Kind::Png {
        lf_png::wrap(
            cover.as_ref(),
            archive.as_ref(),
            sink,
            &mut progress,
            cancel,
        )?;
    } else {
        lf_stream::copy_range(cover.as_ref(), 0, cover_len, sink, &mut progress, cancel)?;
        sink.write_all(&lf::header(n)?)?;
        lf_stream::copy_range(archive.as_ref(), 0, n, sink, &mut progress, cancel)?;
    }
    sink.flush()?;
    cancel.check()?;

    let target = sink.finish()?.ok_or_else(no_readback)?;
    cancel.check()?;
    if target.len() != size || detect_kind(target.as_ref())? != kind {
        return Err(bad());
    }

    match kind {
        Kind::Jpg | Kind::Gif | Kind::Mkv | Kind::Pdf => {
            let (format, plan) = carrier.as_ref().ok_or_else(bad)?;
            plan.check(target.as_ref(), cancel)?;
            let original = plan_for(*format, n)?;
            original.check(target.as_ref(), cancel)?;
        }
        Kind::Png => lf_png::check_cover(cover.as_ref(), target.as_ref(), cancel)?,
        Kind::Mp4 | Kind::Mov => {
            lf_stream::compare_range(cover.as_ref(), 0, target.as_ref(), 0, cover_len, cancel)?;
        }
    }

    let reread = lf::payload(target, budget, cancel)?;
    if reread.len() != n {
        return Err(bad());
    }
    check_lengths(archive.as_ref(), cover.as_ref(), n, cover_len)?;
    lf_stream::compare_range(archive.as_ref(), 0, reread.as_ref(), 0, n, cancel)?;
    drop(reread);

    check_lengths(archive.as_ref(), cover.as_ref(), n, cover_len)?;
    cancel.check()?;
    sink.commit()
}

pub fn wrap(
    kind: u32,
    archive: Arc<dyn RandomReadAt>,
    cover: Arc<dyn RandomReadAt>,
    sink: &mut dyn ArchiveTargetSink,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    let result = stage(kind, archive, cover, sink, budget, cancel);
    if let Err(error) = result {
        return Err(if error.cleanup.is_some() {
            error
        } else {
            error.with_cleanup(sink.abort_and_cleanup())
        });
    }
    Ok(())
}
