//! Seven cover formats and separate opt-in test commands. No network or path-bearing diagnostics.
use super::*;
use apate_core::{lf_png, lf_stream, verify_all, ArchiveTargetSink, ProgressEvent, ProgressSink};
use apate_mp4::lf::carriers::{self, Format};
use apate_mp4::lf::{header, payload, prefix, tagged_offset, PNG};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Reader = Arc<dyn RandomReadAt>;
struct Progress {
    last: Instant,
    lab: bool,
}
impl ProgressSink for Progress {
    fn on_progress(&mut self, e: ProgressEvent) {
        if self.lab && self.last.elapsed() >= Duration::from_millis(500) {
            eprintln!("LF bytes: {}/{}", e.bytes_done, e.bytes_total);
            self.last = Instant::now();
        }
    }
}

/// Verified result of a production `wrap` (also used by the lab commands).
pub(super) struct WrapOutcome {
    pub kind: &'static str,
    pub output_bytes: u64,
    pub payload_bytes: u64,
}

/// Cover label (`png`/`jpeg`/`gif`/`pdf`/`mkv`/`mp4`/`mov`/`standalone`) from the
/// leading bytes of `source`, or `None` when the signature is not recognized.
pub(super) fn covered_label(source: &dyn RandomReadAt) -> Option<&'static str> {
    Kind::of(source).ok().map(Kind::label)
}
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Png,
    Mov,
    Extra(Format),
    Mp4,
    Plain,
}
impl Kind {
    fn of(r: &dyn RandomReadAt) -> Result<Self, ApateError> {
        let sig = prefix(r)?;
        if let Some(f) = Format::detect(&sig) {
            Ok(Self::Extra(f))
        } else if sig == PNG {
            Ok(Self::Png)
        } else if &sig[4..] == b"ftyp" {
            let mut brand = [0; 4];
            r.read_exact_at(
                if sig[..4] == 1u32.to_be_bytes() {
                    16
                } else {
                    8
                },
                &mut brand,
            )?;
            Ok(if &brand == b"qt  " {
                Self::Mov
            } else {
                Self::Mp4
            })
        } else if sig == apate_core::constants::SAFE_V2_MAGIC {
            Ok(Self::Plain)
        } else {
            Err(ApateError::unsupported(
                "lf_signature",
                "Choose a supported cover or a standard encrypted file",
            ))
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Mp4 => "mp4",
            Self::Plain => "standalone",
            Self::Mov => "mov",
            Self::Extra(f) => f.name(),
        }
    }
}
struct Input {
    path: PathBuf,
    file: Reader,
    stamp: std::time::SystemTime,
}
impl Input {
    fn open(path: PathBuf) -> Result<Self, ApateError> {
        fs_io::validate_source_ancestors_no_follow(&path)?;
        let m = std::fs::symlink_metadata(&path)
            .map_err(|e| ApateError::from_io_error(&e, "lf_stat"))?;
        if !m.is_file() {
            return Err(ApateError::unsupported(
                "lf_file",
                "Choose a regular local file",
            ));
        }
        let stamp = m
            .modified()
            .map_err(|e| ApateError::from_io_error(&e, "lf_time"))?;
        let file = Arc::new(FileRandomReadAt::open(&path)?);
        let input = Self { path, file, stamp };
        input.stable()?;
        Ok(input)
    }
    fn stable(&self) -> Result<(), ApateError> {
        let m = std::fs::symlink_metadata(&self.path)
            .map_err(|e| ApateError::from_io_error(&e, "lf_restat"))?;
        if !m.is_file()
            || m.len() != self.file.len()
            || m.modified().ok() != Some(self.stamp)
            || entity_identity_no_follow(&self.path) != self.file.entity_id()
        {
            return Err(ApateError::source_changed(
                "lf_changed",
                "Reselect the original source",
                None,
            ));
        }
        Ok(())
    }
}
fn bad() -> ApateError {
    ApateError::corrupt("lf_layout", "Invalid or changed container layout")
}
fn mp4_size(
    cover: &dyn RandomReadAt,
    n: u64,
    budget: &Budget,
    c: &CancelToken,
) -> Result<u64, ApateError> {
    let info = validate_cover_mp4_for_wrap(cover, budget, c)?;
    if info.mp4_box_count >= budget.max_mp4_top_level_boxes {
        return Err(ApateError::resource_limit(
            "lf_boxes",
            "Too many boxes",
            None,
        ));
    }
    if tagged_offset(cover, budget, c)?.is_some() {
        return Err(bad());
    }
    let header = header(n)?;
    cover
        .len()
        .checked_add(header.len() as u64)
        .and_then(|v| v.checked_add(n))
        .ok_or_else(bad)
}

#[cfg(feature = "lf-lab")]
pub(super) fn run(
    args: Vec<String>,
    budget: Budget,
    creds: passphrase::CredentialArgs,
    cancel_file: Option<PathBuf>,
    cancel: &CancelToken,
) -> Result<u32, ApateError> {
    if let Some(path) = cancel_file.clone() {
        let token = cancel.clone();
        if path.try_exists().unwrap_or(true) {
            return Err(ApateError::cancelled("lf_cancel_file"));
        }
        // This CLI processes one command and exits. No background service.
        std::thread::spawn(move || loop {
            if path.try_exists().unwrap_or(true) {
                token.cancel();
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        });
    }
    if args[0] == "lf-probe" {
        let input = Input::open(args[1].clone().into())?;
        let kind = Kind::of(input.file.as_ref())?;
        let source = payload(input.file.clone(), &budget, cancel)?;
        PublicHeader::parse_and_validate(source.as_ref(), &budget, cancel, true)?;
        input.stable()?;
        println!(
            r#"{{"kind":"{}","payload_bytes":{},"status":"HEADER_ONLY"}}"#,
            kind.label(),
            source.len()
        );
        return Ok(STATUS_OK);
    }
    let wrapping = args[0] == "lf-wrap";
    let cover_path = if wrapping {
        Some(PathBuf::from(args[2].clone()))
    } else {
        None
    };
    let (kind, size, n) = execute_core(
        PathBuf::from(args[1].clone()),
        cover_path,
        PathBuf::from(args.last().unwrap()),
        wrapping,
        creds,
        &budget,
        cancel,
        cancel_file.as_deref(),
        true,
        false,
    )?;
    println!(
        r#"{{"kind":"{}","output_bytes":{},"payload_bytes":{},"status":"VERIFIED_ALL","public_cover_authenticated":false}}"#,
        kind, size, n
    );
    Ok(STATUS_OK)
}

/// Production `velune wrap`: standalone `.velune` in, covered file out. The archive is
/// re-read and fully verified with the supplied credential before the output is
/// committed (no-overwrite sink); a wrong credential fails and leaves no output.
pub(super) fn wrap(
    input: PathBuf,
    cover: PathBuf,
    out: PathBuf,
    creds: passphrase::CredentialArgs,
    budget: &Budget,
    cancel: &CancelToken,
    still: bool,
) -> Result<WrapOutcome, ApateError> {
    let (kind, output_bytes, payload_bytes) = execute_core(
        input,
        Some(cover),
        out,
        true,
        creds,
        budget,
        cancel,
        None,
        false,
        still,
    )?;
    Ok(WrapOutcome {
        kind,
        output_bytes,
        payload_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_core(
    input_path: PathBuf,
    cover_path: Option<PathBuf>,
    out: PathBuf,
    wrapping: bool,
    creds: passphrase::CredentialArgs,
    budget: &Budget,
    cancel: &CancelToken,
    cancel_file: Option<&Path>,
    lab: bool,
    still: bool,
) -> Result<(&'static str, u64, u64), ApateError> {
    let input = Input::open(input_path)?;
    let kind = Kind::of(input.file.as_ref())?;
    let source = payload(input.file.clone(), budget, cancel)?;
    PublicHeader::parse_and_validate(source.as_ref(), budget, cancel, true)?;
    let n = source.len();
    let mut progress = Progress {
        last: Instant::now(),
        lab,
    };
    if wrapping != (kind == Kind::Plain) {
        return Err(ApateError::unsupported(
            "lf_direction",
            "Wrap a standalone snapshot or extract a supported mask",
        ));
    }
    let cover = match cover_path {
        Some(path) => Some(Input::open(path)?),
        None => None,
    };
    let plan_for = |f, mask: &dyn RandomReadAt| {
        if still {
            carriers::still_jpeg_plan(mask,n,cancel)
        } else {
            carriers::plan(f,mask,n,cancel)
        }
    };
    let mut extra = None;
    let (dest, size) = if let Some(ref mask) = cover {
        let mask = mask.file.as_ref();
        let k = Kind::of(mask)?;
        if still && k!=Kind::Extra(Format::Jpeg) {
            return Err(ApateError::invalid_argument("still_requires_jpeg","Choose a JPG cover with --jpeg-still"));
        }
        (
            k,
            match k {
                Kind::Png => lf_png::plan(mask, n, cancel)?,
                Kind::Extra(f) => {
                    let plan = plan_for(f,mask).map_err(|e| {
                        if !still && matches!(f, Format::Jpeg) && e.reason=="lf_container" {
                            ApateError::corrupt("jpeg_cover", "Try --jpeg-still for a motion photo or choose another JPG")
                        } else { e }
                    })?;
                    let size = plan.size();
                    extra = Some(plan);
                    size
                }
                Kind::Mp4 | Kind::Mov => mp4_size(mask, n, budget, cancel)?,
                Kind::Plain => return Err(bad()),
            },
        )
    } else {
        (Kind::Plain, n)
    };
    if paths_are_same_file(&input.path, &out)
        || cover
            .as_ref()
            .is_some_and(|x| paths_are_same_file(&x.path, &out))
    {
        return Err(ApateError::same_source_target(
            "lf_same",
            "Output must be new",
        ));
    }
    super::space(&out, size)?;
    let credential = creds.load_unlock_credential()?;
    cancel.check()?;
    let mut sink = FsArchiveTargetSink::create_new(out)?;
    let staged = (|| {
        if lab {
            eprintln!("LF write: {size} bytes");
        }
        if wrapping && lab {
            eprintln!("Always send the original through cloud drives and messaging apps. Keep the .velune file separately. Others can see the cover, size and metadata.");
            if matches!(dest, Kind::Extra(Format::Pdf | Format::Mkv)) {
                eprintln!("Anyone can save the encrypted attachment. Opening it still requires a password or recovery key.");
            }
        }
        if let Some(ref mask) = cover {
            let m = mask.file.as_ref();
            if let Some(plan) = &extra {
                plan.write(source.as_ref(), &mut sink, &mut progress, cancel)?;
            } else if dest == Kind::Png {
                lf_png::wrap(m, source.as_ref(), &mut sink, &mut progress, cancel)?;
            } else {
                lf_stream::copy_range(m, 0, m.len(), &mut sink, &mut progress, cancel)?;
                sink.write_all(&header(n)?)?;
            }
        }
        if dest != Kind::Png && extra.is_none() {
            lf_stream::copy_range(source.as_ref(), 0, n, &mut sink, &mut progress, cancel)?;
        }
        sink.flush()?;
        cancel.check()?;
        if lab {
            eprintln!("LF readback");
        }
        let target = sink.finish()?.ok_or_else(bad)?;
        if target.len() != size || Kind::of(target.as_ref())? != dest {
            return Err(bad());
        }
        if let Some(ref mask) = cover {
            let m = mask.file.as_ref();
            if let Some(plan) = &extra {
                plan.check(target.as_ref(), cancel)?;
                let original = plan_for(
                    match dest {
                        Kind::Extra(f) => f,
                        _ => return Err(bad()),
                    },
                    m,
                )?;
                original.check(target.as_ref(), cancel)?;
            } else if dest == Kind::Png {
                lf_png::check_cover(m, target.as_ref(), cancel)?
            } else {
                lf_stream::compare_range(m, 0, target.as_ref(), 0, m.len(), cancel)?
            }
        }
        let reread = payload(target, budget, cancel)?;
        if reread.len() != n {
            return Err(bad());
        }
        lf_stream::compare_range(source.as_ref(), 0, reread.as_ref(), 0, n, cancel)?;
        if lab {
            eprintln!("LF verify");
        }
        let report = verify_all(reread, credential, budget, &mut progress, cancel)?;
        if report.status != VerifyStatus::VerifiedAll {
            return Err(bad());
        }
        input.stable()?;
        if let Some(ref mask) = cover {
            mask.stable()?
        }
        cancel.check()?;
        if cancel_file.is_some_and(|p| p.try_exists().unwrap_or(true)) {
            return Err(ApateError::cancelled("lf_cancel_file"));
        }
        sink.commit()
    })();
    if let Err(e) = staged {
        return Err(if e.cleanup.is_some() {
            e
        } else {
            e.with_cleanup(sink.abort_and_cleanup())
        });
    }
    Ok((dest.label(), size, n))
}

#[cfg(feature = "lf-lab")]
pub(super) fn parse(
    args: &[String],
    mut i: usize,
    mut json: bool,
    mut budget: Budget,
) -> Result<cli::ParsedCli, ApateError> {
    let mut files = vec![args[i - 1].clone()];
    let mut creds = passphrase::CredentialArgs::default();
    let mut cancel_file = None;
    let usage = || {
        ApateError::invalid_argument("lf_usage","Use lf-probe INPUT, lf-wrap INPUT COVER OUTPUT, or lf-extract INPUT OUTPUT. Writes need one credential.")
    };
    while i < args.len() {
        if args[i] == "--cancel-file" {
            i += 1;
            if cancel_file.is_some() {
                return Err(usage());
            }
            cancel_file = Some(PathBuf::from(args.get(i).ok_or_else(usage)?));
        } else if !cli::try_parse_common_flag(
            args,
            &mut i,
            &mut json,
            &mut budget,
            Some(&mut creds),
        )? {
            if args[i].starts_with('-') {
                return Err(usage());
            }
            files.push(args[i].clone());
        }
        i += 1;
    }
    let count = match files[0].as_str() {
        "lf-wrap" => 4,
        "lf-extract" => 3,
        _ => 2,
    };
    if files.len() != count || creds.is_specified() != (count != 2) {
        return Err(usage());
    }
    budget.validate()?;
    Ok(cli::ParsedCli {
        json,
        budget,
        command: Command::Lab {
            files,
            creds,
            cancel_file,
        },
    })
}
