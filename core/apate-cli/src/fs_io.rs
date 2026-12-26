//! Filesystem I/O adapters for `apate-cli` (`#![forbid(unsafe_code)]`).
//!
//! Provides:
//! - `FileRandomReadAt`: concurrent `pread`-backed `RandomReadAt` on Unix with `(dev, ino)` identity.
//! - `FsArchiveTargetSink`: atomic temp-file sequential sink with independent reopen + no-overwrite commit.
//! - `FsExportTargetSink`: atomic per-file temp-file export sink with `abort_and_cleanup` and no-overwrite.
//! - `FsDataSource` + symlink-safe input scanner (`follow_links(false)`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use apate_core::{
    ApateError, ApateErrorCode, ArchiveTargetSink, CleanupReport, EntityIdentity,
    ExistingTargetProbe, ExportFileWriter, ExportTargetSink, RandomReadAt, ReopenableDataSource,
    SourceInput, SourceInputKind,
};
#[cfg(unix)]
use rustix::fs::{
    fstat, linkat, mkdirat, openat, statat, unlinkat, AtFlags, FileType as RustixFileType, Mode,
    OFlags, CWD,
};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(not(unix))]
use sha2::Digest;
use walkdir::WalkDir;

use crate::json::hex_encode;

/// Strips trailing path separators (and trailing `.`) from non-root paths so POSIX
/// `symlink_metadata` inspects a symlink itself instead of dereferencing it (`P1-06-R2-CARBON-BLK-01`).
pub fn strip_trailing_separators(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    path.components().collect()
}

/// Returns true if a non-root path explicitly ends with a directory separator (`/` on Unix).
fn has_trailing_separator(path: &Path) -> bool {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.len() <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        raw.ends_with(b"/")
    }
    #[cfg(not(unix))]
    {
        raw.ends_with(b"/") || raw.ends_with(b"\\")
    }
}

/// Top-level macOS OS symlinks (`/tmp`, `/var`, `/etc` -> `/private/*`) that are legitimate
/// system directory aliases rather than user symlinks.
fn is_macos_os_root_symlink(path: &Path) -> bool {
    cfg!(target_os = "macos")
        && path.parent() == Some(Path::new("/"))
        && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
}

fn is_not_a_directory_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if let Some(raw) = err.raw_os_error() {
        // ENOTDIR = 20 on macOS and Linux.
        return raw == 20;
    }
    #[cfg(windows)]
    if let Some(raw) = err.raw_os_error() {
        // ERROR_DIRECTORY = 267 on Windows.
        return raw == 267;
    }
    false
}

#[cfg(unix)]
fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x10000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_eloop_error(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const ELOOP: i32 = -1;

    err.raw_os_error() == Some(ELOOP)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl FileId {
    #[allow(clippy::unnecessary_cast)]
    fn from_rustix_stat(st: &rustix::fs::Stat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        }
    }
}

#[cfg(unix)]
fn map_rustix_errno(err: Errno, reason: &'static str) -> ApateError {
    let io_err = std::io::Error::from(err);
    ApateError::from_io_error(&io_err, reason)
}

#[cfg(unix)]
fn is_rustix_hard_link_unsupported(err: Errno) -> bool {
    matches!(err, Errno::XDEV | Errno::NOSYS | Errno::OPNOTSUPP)
}

#[cfg(unix)]
fn dir_create_mode() -> Mode {
    Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH
}

#[cfg(unix)]
fn private_temp_mode() -> Mode {
    Mode::RUSR | Mode::WUSR
}

/// Opens an existing directory by stepping through EVERY path component via `rustix::fs::openat`
/// with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, holding a kernel-pinned `OwnedFd` to the verified
/// parent directory (`P1-06-S04-01`). Only top-level macOS OS root aliases (`/tmp`, `/var`, `/etc`)
/// are permitted to dereference at depth 1.
#[cfg(unix)]
fn open_validated_dir_fd(dir_path: &Path) -> Result<(OwnedFd, FileId), ApateError> {
    open_dir_fd_internal(dir_path, false)
}

/// Same as [`open_validated_dir_fd`], creating missing real subdirectories step-by-step via
/// `mkdirat` + `openat(..., O_DIRECTORY | O_NOFOLLOW)` relative to the held `OwnedFd`.
#[cfg(unix)]
fn open_or_create_validated_dir_fd(dir_path: &Path) -> Result<(OwnedFd, FileId), ApateError> {
    open_dir_fd_internal(dir_path, true)
}

#[cfg(unix)]
fn open_dir_fd_internal(
    dir_path: &Path,
    create_missing: bool,
) -> Result<(OwnedFd, FileId), ApateError> {
    let clean = strip_trailing_separators(dir_path);
    if clean.as_os_str().is_empty() {
        return Err(ApateError::invalid_path(
            "export_root_empty",
            "destination directory path is empty",
        ));
    }

    let is_abs = clean.is_absolute();
    let start_str = if is_abs { "/" } else { "." };
    let mut cur_fd = openat(
        CWD,
        start_str,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_rustix_errno(e, "dir_start_open_failed"))?;
    let mut cur_path = PathBuf::new();

    for comp in clean.components() {
        match comp {
            Component::RootDir => {
                cur_path.push("/");
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur_fd = openat(
                    &cur_fd,
                    "..",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| map_dir_open_errno(e, "parent_dir_step_failed"))?;
                cur_path.push("..");
            }
            Component::Normal(seg) => {
                let next_path = cur_path.join(seg);
                let allow_os_alias = is_macos_os_root_symlink(&next_path);
                let flags = if allow_os_alias {
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
                } else {
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
                };
                match openat(&cur_fd, seg, flags, Mode::empty()) {
                    Ok(next_fd) => {
                        cur_fd = next_fd;
                    }
                    Err(Errno::NOENT) if create_missing && !allow_os_alias => {
                        match mkdirat(&cur_fd, seg, dir_create_mode()) {
                            Ok(()) | Err(Errno::EXIST) => {}
                            Err(e) => {
                                return Err(map_rustix_errno(e, "export_root_create_failed"));
                            }
                        }
                        cur_fd = openat(
                            &cur_fd,
                            seg,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|e| map_dir_open_errno(e, "export_dir_open_after_create_failed"))?;
                    }
                    Err(e) => {
                        return Err(map_dir_open_errno(e, "parent_dir_open_failed"));
                    }
                }
                cur_path = next_path;
            }
            Component::Prefix(_) => {
                return Err(ApateError::unsupported(
                    "dirfd_prefix_unsupported",
                    "Windows path prefixes are unsupported in Unix dirfd walker",
                ));
            }
        }
    }

    let st = fstat(&cur_fd).map_err(|e| map_rustix_errno(e, "parent_dir_fstat_failed"))?;
    if !RustixFileType::from_raw_mode(st.st_mode).is_dir() {
        return Err(ApateError::invalid_path(
            "parent_dir_not_dir",
            "destination parent path is not a directory",
        ));
    }
    Ok((cur_fd, FileId::from_rustix_stat(&st)))
}

#[cfg(unix)]
fn map_dir_open_errno(err: Errno, reason: &'static str) -> ApateError {
    match err {
        Errno::LOOP => ApateError::invalid_path(
            "export_root_is_symlink",
            "destination directory or ancestor is a symbolic link",
        ),
        Errno::NOTDIR => ApateError::invalid_path(
            "export_root_not_dir",
            "destination directory or ancestor is not a directory",
        ),
        Errno::NOENT => ApateError::invalid_path(
            "target_parent_missing",
            "destination directory does not exist",
        ),
        other => map_rustix_errno(other, reason),
    }
}

/// Steps relative to a held `root_fd`, ensuring every segment is a real non-symlink directory
/// (creating missing directories via `mkdirat`) and returning the leaf directory's `(OwnedFd, FileId)`.
#[cfg(unix)]
fn ensure_subdir_fd_no_symlinks(
    root_fd: &OwnedFd,
    root_id: FileId,
    dir_segments: &[&str],
) -> Result<(OwnedFd, FileId), ApateError> {
    let mut cur_fd = root_fd
        .try_clone()
        .map_err(|e| ApateError::from_io_error(&e, "dirfd_clone_failed"))?;
    let mut cur_id = root_id;

    for seg in dir_segments {
        match openat(
            &cur_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next_fd) => {
                let st = fstat(&next_fd).map_err(|e| map_rustix_errno(e, "export_dir_fstat_failed"))?;
                cur_id = FileId::from_rustix_stat(&st);
                cur_fd = next_fd;
            }
            Err(Errno::NOENT) => {
                match mkdirat(&cur_fd, *seg, dir_create_mode()) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(map_rustix_errno(e, "export_dir_create_failed")),
                }
                let next_fd = openat(
                    &cur_fd,
                    *seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| match e {
                    Errno::LOOP => ApateError::invalid_path(
                        "export_target_symlink_forbidden",
                        "refusing to traverse or write through existing symlink under export root",
                    ),
                    Errno::NOTDIR => ApateError::invalid_path(
                        "export_dir_path_not_dir",
                        "non-directory exists where export directory is required",
                    ),
                    other => map_rustix_errno(other, "export_dir_open_failed"),
                })?;
                let st = fstat(&next_fd).map_err(|e| map_rustix_errno(e, "export_dir_fstat_failed"))?;
                cur_id = FileId::from_rustix_stat(&st);
                cur_fd = next_fd;
            }
            Err(Errno::LOOP) => {
                return Err(ApateError::invalid_path(
                    "export_target_symlink_forbidden",
                    "refusing to traverse or write through existing symlink under export root",
                ));
            }
            Err(Errno::NOTDIR) => {
                return Err(ApateError::invalid_path(
                    "export_dir_path_not_dir",
                    "non-directory exists where export directory is required",
                ));
            }
            Err(e) => return Err(map_rustix_errno(e, "export_dir_open_failed")),
        }
    }

    Ok((cur_fd, cur_id))
}

/// Strictly `dirfd`-relative existence probe beneath a held `root_fd`, refusing any symlink
/// (intermediate, leaf, or dangling) or non-directory intermediate segment with `INVALID_PATH(15)`.
#[cfg(unix)]
fn probe_target_exists_under_dirfd(
    root_fd: &OwnedFd,
    target_rel_path: &str,
) -> Result<bool, ApateError> {
    let segments = validate_rel_segments(target_rel_path)?;
    let mut cur_fd = root_fd
        .try_clone()
        .map_err(|e| ApateError::from_io_error(&e, "dirfd_clone_failed"))?;

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if is_last {
            match statat(&cur_fd, *seg, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if RustixFileType::from_raw_mode(st.st_mode).is_symlink() {
                        return Err(ApateError::invalid_path(
                            "export_target_symlink_forbidden",
                            "refusing to traverse or target existing symlink under export root",
                        ));
                    }
                    return Ok(true);
                }
                Err(Errno::NOENT) => return Ok(false),
                Err(e) => return Err(map_rustix_errno(e, "export_probe_statat_failed")),
            }
        } else {
            match openat(
                &cur_fd,
                *seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(next_fd) => cur_fd = next_fd,
                Err(Errno::NOENT) => return Ok(false),
                Err(Errno::LOOP) => {
                    return Err(ApateError::invalid_path(
                        "export_target_symlink_forbidden",
                        "refusing to traverse or target existing symlink under export root",
                    ));
                }
                Err(Errno::NOTDIR) => {
                    return Err(ApateError::invalid_path(
                        "export_dir_path_not_dir",
                        "non-directory exists along export directory path",
                    ));
                }
                Err(e) => return Err(map_rustix_errno(e, "export_probe_openat_failed")),
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn target_entity_id_under_dirfd(
    root_fd: &OwnedFd,
    target_rel_path: &str,
) -> Option<EntityIdentity> {
    let segments = validate_rel_segments(target_rel_path).ok()?;
    let mut cur_fd = root_fd.try_clone().ok()?;
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if is_last {
            let st = statat(&cur_fd, *seg, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            if RustixFileType::from_raw_mode(st.st_mode).is_symlink() {
                return None;
            }
            #[allow(clippy::unnecessary_cast)]
            return Some(EntityIdentity::UnixDeviceInode {
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
            });
        } else {
            cur_fd = openat(
                &cur_fd,
                *seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
        }
    }
    None
}

#[cfg(unix)]
fn verify_parent_path_unchanged(parent_path: &Path, expected_id: FileId) -> Result<(), ApateError> {
    let (_fd, cur_id) = open_validated_dir_fd(parent_path)?;
    if cur_id != expected_id {
        return Err(ApateError::invalid_path(
            "target_parent_identity_changed",
            "destination parent directory identity changed during operation",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn combine_cleanup_reports(a: &CleanupReport, b: &CleanupReport) -> CleanupReport {
    if a.target_deleted
        && b.target_deleted
        && !a.residual_bytes_possible
        && !b.residual_bytes_possible
    {
        CleanupReport::deleted()
    } else {
        CleanupReport {
            target_deleted: false,
            residual_bytes_possible: true,
            cleanup_error: a
                .cleanup_error
                .or(b.cleanup_error)
                .or(Some(ApateErrorCode::Io)),
        }
    }
}

fn entity_identity_from_metadata(meta: &fs::Metadata, clean_path: &Path) -> Option<EntityIdentity> {
    #[cfg(unix)]
    {
        let _ = clean_path;
        Some(EntityIdentity::UnixDeviceInode {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        let canon = fs::canonicalize(clean_path).ok()?;
        let digest: [u8; 32] = sha2::Sha256::digest(canon.to_string_lossy().as_bytes()).into();
        Some(EntityIdentity::OpaqueKey(digest))
    }
}

/// Computes `EntityIdentity` WITHOUT EVER following a symlink (`P1-06-R2-CARBON-BLK-01`).
/// Returns `None` if `path` does not exist or is a symlink.
pub fn entity_identity_no_follow(path: &Path) -> Option<EntityIdentity> {
    let clean = strip_trailing_separators(path);
    let meta = fs::symlink_metadata(&clean).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    entity_identity_from_metadata(&meta, &clean)
}

/// Computes `EntityIdentity` for an existing path (using `(dev, ino)` on Unix).
pub fn entity_identity_for_existing_path(path: &Path) -> Option<EntityIdentity> {
    entity_identity_no_follow(path)
}

/// Checks whether two paths refer to the same underlying file entity without following
/// symlinks on the output target `target_path` (`P1-06-R2-CARBON-BLK-01`).
pub fn paths_are_same_file(source_path: &Path, target_path: &Path) -> bool {
    let cs = strip_trailing_separators(source_path);
    let ct = strip_trailing_separators(target_path);
    // Never open/follow a symlink on `target_path`.
    let Ok(tmeta) = fs::symlink_metadata(&ct) else {
        return false;
    };
    if tmeta.file_type().is_symlink() {
        return false;
    }
    let Ok(smeta) = fs::metadata(&cs) else {
        return false;
    };
    entity_identity_from_metadata(&smeta, &cs)
        .zip(entity_identity_from_metadata(&tmeta, &ct))
        .map(|(a, b)| a == b)
        .unwrap_or(false)
}

/// Validates that EVERY ancestor of a source path up to `/` (or relative start) is NOT a user
/// symlink (rejecting `/Volumes/Macintosh HD`, `<user_sym>/file`, `<dangling_sym>/file`, etc.
/// while allowing macOS top-level OS aliases `/tmp`, `/var`, `/etc`) (`P1-06-R2-CARBON-BLK-01`).
pub fn validate_source_ancestors_no_follow(clean_path: &Path) -> Result<(), ApateError> {
    let mut anc = clean_path.parent();
    while let Some(p) = anc {
        if p.as_os_str().is_empty() || p == Path::new("/") {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !is_macos_os_root_symlink(p) {
                        return Err(ApateError::invalid_path(
                            "source_ancestor_is_symlink",
                            "input source ancestor is a symbolic link",
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(ApateError::invalid_path(
                        "source_ancestor_not_dir",
                        "input source ancestor is not a directory",
                    ));
                }
            }
            Err(ae) if ae.kind() == std::io::ErrorKind::NotFound || is_not_a_directory_error(&ae) => {
                // Keep walking up so higher existing symlink/non-dir ancestors report INVALID_PATH(15).
            }
            Err(ae) => {
                return Err(ApateError::from_io_error(&ae, "source_ancestor_stat_failed"));
            }
        }
        anc = p.parent();
    }
    Ok(())
}

/// Random-access file reader using `pread` on Unix (thread-safe, zero seek lock).
pub struct FileRandomReadAt {
    file: File,
    len: u64,
    entity_id: Option<EntityIdentity>,
}

impl FileRandomReadAt {
    pub fn open(path: &Path) -> Result<Self, ApateError> {
        let file =
            File::open(path).map_err(|e| ApateError::from_io_error(&e, "archive_open_failed"))?;
        Self::from_open_file(file, path)
    }

    fn from_open_file(file: File, path: &Path) -> Result<Self, ApateError> {
        let meta = file
            .metadata()
            .map_err(|e| ApateError::from_io_error(&e, "archive_stat_failed"))?;
        if !meta.is_file() {
            return Err(ApateError::local_copy_required(
                "input_not_regular_file",
                "input path is not a seekable regular file",
            ));
        }
        let entity_id = entity_identity_from_metadata(&meta, path);

        Ok(Self {
            file,
            len: meta.len(),
            entity_id,
        })
    }
}

impl RandomReadAt for FileRandomReadAt {
    fn len(&self) -> u64 {
        self.len
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| ApateError::out_of_bounds("file_read_overflow", "read offset overflow"))?;
        if end > self.len {
            return Err(ApateError::corrupt(
                "file_unexpected_eof",
                "attempted to read beyond file length",
            ));
        }
        #[cfg(unix)]
        {
            self.file
                .read_exact_at(buf, offset)
                .map_err(|e| ApateError::from_io_error(&e, "file_pread_failed"))
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < buf.len() {
                let read = self.file.seek_read(&mut buf[done..], offset + done as u64)
                    .map_err(|e| ApateError::from_io_error(&e, "archive_read"))?;
                if read == 0 { return Err(ApateError::corrupt("short", "short read")); }
                done += read;
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = self
                .file
                .try_clone()
                .map_err(|e| ApateError::from_io_error(&e, "file_clone_failed"))?;
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| ApateError::from_io_error(&e, "file_seek_failed"))?;
            f.read_exact(buf)
                .map_err(|e| ApateError::from_io_error(&e, "file_read_failed"))
        }
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }
}

/// Reopenable sequential reader for an input file during two-pass `create`.
///
/// Re-verifies full ancestor symlink boundary, opens with Unix `O_NOFOLLOW`, and checks that
/// the opened FD's `is_file()`, `(dev, ino)` identity, and byte length still match discovery
/// on BOTH Pass 1 and Pass 2 (`P1-06-R2-CARBON-BLK-01`).
pub struct FsDataSource {
    path: PathBuf,
    entity_id: Option<EntityIdentity>,
    expected_len: u64,
}

impl FsDataSource {
    fn from_validated(clean_path: PathBuf, lmeta: &fs::Metadata) -> Self {
        let entity_id = entity_identity_from_metadata(lmeta, &clean_path);
        Self {
            path: clean_path,
            entity_id,
            expected_len: lmeta.len(),
        }
    }
}

impl ReopenableDataSource for FsDataSource {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
        validate_source_ancestors_no_follow(&self.path)?;

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(unix_o_nofollow_flag());
        }
        let f = opts.open(&self.path).map_err(|e| {
            #[cfg(unix)]
            if is_eloop_error(&e) {
                return ApateError::invalid_path(
                    "source_replaced_with_symlink",
                    "input source was replaced with a symbolic link",
                );
            }
            ApateError::from_io_error(&e, "source_file_open_failed")
        })?;
        let fmeta = f
            .metadata()
            .map_err(|e| ApateError::from_io_error(&e, "source_file_stat_failed"))?;
        if !fmeta.is_file() {
            return Err(ApateError::source_changed(
                "source_type_changed",
                "input source is no longer a regular file",
                None,
            ));
        }
        let opened_eid = entity_identity_from_metadata(&fmeta, &self.path);
        if self.entity_id.is_some() && opened_eid != self.entity_id {
            return Err(ApateError::source_changed(
                "source_identity_changed",
                "input source file identity changed between scan and read",
                None,
            ));
        }
        if fmeta.len() != self.expected_len {
            return Err(ApateError::source_changed(
                "source_length_changed",
                "input source file length changed between scan and read",
                None,
            ));
        }
        Ok(Box::new(f))
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }
}

/// Generates a unique temporary filename (single segment, no path separators).
#[cfg(any(unix, windows))]
fn make_temp_filename(tag: &str) -> Result<String, ApateError> {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|_| ApateError::io("temp_rng_failed", "CSPRNG failed creating temp suffix"))?;
    let pid = std::process::id();
    let suffix = hex_encode(&rnd);
    Ok(format!(".apate.{tag}.{pid}.{suffix}.tmp"))
}

#[cfg(all(test, unix))]
#[derive(Default)]
struct BoundTempTestHooks {
    before_commit_linkat: Option<Box<dyn FnOnce() + Send>>,
    before_cleanup_unlinkat: Option<Box<dyn FnOnce() + Send>>,
    before_temp_unlink_after_commit: Option<Box<dyn FnOnce() + Send>>,
    after_temp_unlink_before_final_check: Option<Box<dyn FnOnce() + Send>>,
}

/// Kernel-handle-bound temporary target holding a stable directory `OwnedFd` across creation,
/// readback reopen, atomic no-overwrite `linkat` commit, and honest `unlinkat` cleanup (`P1-06-S04-01`).
///
/// Eliminates the path-based TOCTOU race between parent-directory identity checks and
/// `remove_file`/`hard_link` syscalls: every critical operation executes strictly relative to
/// `parent_fd`, so even a concurrent directory replacement between check and syscall can NEVER
/// delete from or write into the replacement directory.
#[cfg(unix)]
struct BoundTempTarget {
    parent_path: PathBuf,
    parent_fd: OwnedFd,
    parent_id: FileId,
    temp_name: String,
    temp_id: FileId,
    final_name: String,
    temp_created_on_disk: bool,
    last_cleanup: Option<CleanupReport>,
    #[cfg(test)]
    before_commit_linkat: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    before_cleanup_unlinkat: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    before_temp_unlink_after_commit: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    after_temp_unlink_before_final_check: Option<Box<dyn FnOnce() + Send>>,
}

#[cfg(unix)]
impl BoundTempTarget {
    fn create_for_file_path(
        raw_final_path: &Path,
        tag: &str,
        exists_reason: &'static str,
    ) -> Result<(Self, File), ApateError> {
        let clean_final = strip_trailing_separators(raw_final_path);
        if has_trailing_separator(raw_final_path) {
            return Err(ApateError::invalid_path(
                "target_path_trailing_separator",
                "output file path must not end with a directory separator",
            )
            .with_cleanup(CleanupReport::deleted()));
        }
        let final_name = clean_final
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                ApateError::invalid_path(
                    "target_missing_utf8_name",
                    "output file path must have a valid UTF-8 filename",
                )
            })?
            .to_owned();
        let parent_path = clean_final
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let (parent_fd, parent_id) = open_validated_dir_fd(&parent_path)?;
        Self::create_in_dir(
            parent_path,
            parent_fd,
            parent_id,
            final_name,
            tag,
            exists_reason,
        )
    }

    fn create_in_dir(
        parent_path: PathBuf,
        parent_fd: OwnedFd,
        parent_id: FileId,
        final_name: String,
        tag: &str,
        exists_reason: &'static str,
    ) -> Result<(Self, File), ApateError> {
        // Refuse to overwrite ANY existing file, dir, or symlink (including dangling) inside `parent_fd`.
        match statat(&parent_fd, &final_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(ApateError::invalid_path(
                    exists_reason,
                    "destination file already exists; refusing to overwrite",
                )
                .with_cleanup(CleanupReport::deleted()));
            }
            Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(map_rustix_errno(e, "target_statat_failed"));
            }
        }

        let temp_name = make_temp_filename(tag)?;
        let temp_fd = openat(
            &parent_fd,
            &temp_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            private_temp_mode(),
        )
        .map_err(|e| map_rustix_errno(e, "temp_file_create_failed"))?;

        let st = match fstat(&temp_fd) {
            Ok(s) => s,
            Err(e) => {
                drop(temp_fd);
                let _ = unlinkat(&parent_fd, &temp_name, AtFlags::empty());
                return Err(map_rustix_errno(e, "temp_file_fstat_failed")
                    .with_cleanup(CleanupReport::failed(ApateErrorCode::Io)));
            }
        };
        let temp_id = FileId::from_rustix_stat(&st);
        let file = File::from(temp_fd);

        let mut bound = Self {
            parent_path,
            parent_fd,
            parent_id,
            temp_name,
            temp_id,
            final_name,
            temp_created_on_disk: true,
            last_cleanup: None,
            #[cfg(test)]
            before_commit_linkat: None,
            #[cfg(test)]
            before_cleanup_unlinkat: None,
            #[cfg(test)]
            before_temp_unlink_after_commit: None,
            #[cfg(test)]
            after_temp_unlink_before_final_check: None,
        };
        if let Err(err) = bound.verify_temp_in_bound_dir() {
            drop(file);
            let cleanup = bound.cleanup_honest();
            return Err(err.with_cleanup(cleanup));
        }
        Ok((bound, file))
    }

    fn verify_temp_in_bound_dir(&self) -> Result<(), ApateError> {
        let pstat = fstat(&self.parent_fd).map_err(|e| map_rustix_errno(e, "parent_fstat_failed"))?;
        if FileId::from_rustix_stat(&pstat) != self.parent_id {
            return Err(ApateError::invalid_path(
                "bound_parent_fd_mismatch",
                "bound parent directory handle identity mismatch",
            ));
        }
        let tst = statat(&self.parent_fd, &self.temp_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| map_rustix_errno(e, "temp_statat_failed"))?;
        let ftype = RustixFileType::from_raw_mode(tst.st_mode);
        if ftype.is_symlink() || !ftype.is_file() {
            return Err(ApateError::invalid_path(
                "temp_target_not_regular_file",
                "temporary target in bound directory is no longer a regular file",
            ));
        }
        if FileId::from_rustix_stat(&tst) != self.temp_id {
            return Err(ApateError::invalid_path(
                "temp_identity_changed",
                "temporary file identity changed during operation",
            ));
        }
        Ok(())
    }

    /// Reopens the temporary archive strictly relative to `parent_fd` with `O_NOFOLLOW`
    /// and verifies the opened FD's `(dev, ino)` equals `self.temp_id`.
    fn reopen_readonly_verified(&self) -> Result<FileRandomReadAt, ApateError> {
        verify_parent_path_unchanged(&self.parent_path, self.parent_id)?;
        let fd = openat(
            &self.parent_fd,
            &self.temp_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::LOOP => ApateError::invalid_path(
                "temp_replaced_with_symlink",
                "temporary target was replaced with a symbolic link",
            ),
            other => map_rustix_errno(other, "archive_reopen_failed"),
        })?;
        let st = fstat(&fd).map_err(|e| map_rustix_errno(e, "archive_fstat_failed"))?;
        if FileId::from_rustix_stat(&st) != self.temp_id {
            return Err(ApateError::invalid_path(
                "temp_identity_changed_on_reopen",
                "temporary file identity changed when reopening for verification",
            ));
        }
        let file = File::from(fd);
        FileRandomReadAt::from_open_file(file, &self.parent_path.join(&self.temp_name))
    }

    /// Honestly unlinks our temporary file strictly relative to `parent_fd` via `unlinkat`
    /// (`P1-06-S04-01`).
    ///
    /// Because `unlinkat` targets `self.parent_fd` directly, a concurrent directory swap on
    /// `self.parent_path` can NEVER delete any object from the replacement directory.
    /// Conversely, if our temp file vanished (`ENOENT`) while `temp_created_on_disk == true`,
    /// changed inode, or `unlinkat` failed (e.g. `chmod 0555` -> `EACCES`), conservatively reports
    /// `target_deleted = false, residual_bytes_possible = true`.
    fn cleanup_honest(&mut self) -> CleanupReport {
        if let Some(ref prev) = self.last_cleanup {
            return prev.clone();
        }
        if !self.temp_created_on_disk {
            let r = CleanupReport::deleted();
            self.last_cleanup = Some(r.clone());
            return r;
        }

        if let Err(err) = self.verify_temp_in_bound_dir() {
            let r = CleanupReport::failed(err.code);
            self.last_cleanup = Some(r.clone());
            return r;
        }

        // Controllable test hook right AFTER identity check and right BEFORE `unlinkat`
        // (exact TOCTOU window audited in R3 §三!).
        #[cfg(test)]
        if let Some(hook) = self.before_cleanup_unlinkat.take() {
            hook();
        }

        if let Err(e) = unlinkat(&self.parent_fd, &self.temp_name, AtFlags::empty()) {
            let mapped = map_rustix_errno(e, "temp_cleanup_failed");
            let r = CleanupReport::failed(mapped.code);
            self.last_cleanup = Some(r.clone());
            return r;
        }

        // Confirm via `statat(&self.parent_fd, ...)` that the temp file is genuinely gone!
        match statat(&self.parent_fd, &self.temp_name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {
                self.temp_created_on_disk = false;
                let r = CleanupReport::deleted();
                self.last_cleanup = Some(r.clone());
                r
            }
            _ => {
                let r = CleanupReport::failed(ApateErrorCode::Io);
                self.last_cleanup = Some(r.clone());
                r
            }
        }
    }

    /// Rolls back a freshly linked `final_name` strictly relative to `self.parent_fd` ONLY after
    /// verifying via `statat(..., SYMLINK_NOFOLLOW)` that `final_name` still has our exact
    /// `self.temp_id` (regular file, non-symlink), then confirming `ENOENT` after `unlinkat`
    /// (`P1-06-S04-01`). Never touches any replacement directory.
    fn rollback_final_link_in_bound_dir(&self) -> CleanupReport {
        let st = match statat(&self.parent_fd, &self.final_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(e) => {
                let mapped = map_rustix_errno(e, "final_rollback_statat_failed");
                return CleanupReport::failed(mapped.code);
            }
        };
        let ftype = RustixFileType::from_raw_mode(st.st_mode);
        if ftype.is_symlink() || !ftype.is_file() || FileId::from_rustix_stat(&st) != self.temp_id {
            return CleanupReport::failed(ApateErrorCode::InvalidPath);
        }
        if let Err(e) = unlinkat(&self.parent_fd, &self.final_name, AtFlags::empty()) {
            let mapped = map_rustix_errno(e, "final_rollback_unlinkat_failed");
            return CleanupReport::failed(mapped.code);
        }
        match statat(&self.parent_fd, &self.final_name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => CleanupReport::deleted(),
            _ => CleanupReport::failed(ApateErrorCode::Io),
        }
    }

    /// Atomically promotes `temp_name` to `final_name` strictly relative to `parent_fd` via
    /// `linkat` WITHOUT overwriting any existing file or symlink (`P1-06-S04-01`).
    ///
    /// Verifies that the user-specified `parent_path` still points to `parent_id` both BEFORE
    /// and AFTER `linkat`:
    /// - If it moved or was replaced before `linkat`, refuses to commit and cleans up our temp
    ///   file via `parent_fd` without touching any replacement directory.
    /// - Even if a concurrent process moves or replaces `parent_path` in the microsecond window
    ///   between the pre-check and `linkat`, `linkat` operates exclusively on `parent_fd` (zero
    ///   writes to the replacement directory), and the post-`linkat` re-check immediately detects
    ///   the move, rolls back BOTH `final_name` and `temp_name` via `parent_fd`, and returns an
    ///   explicit error (`INVALID_PATH(15)`) with an honest `CleanupReport` (never `Ok(())`!).
    fn commit_no_overwrite(&mut self) -> Result<(), ApateError> {
        if let Err(err) = verify_parent_path_unchanged(&self.parent_path, self.parent_id) {
            let cleanup = self.cleanup_honest();
            return Err(err.with_cleanup(cleanup));
        }
        if let Err(err) = self.verify_temp_in_bound_dir() {
            let cleanup = self.cleanup_honest();
            return Err(err.with_cleanup(cleanup));
        }
        match statat(&self.parent_fd, &self.final_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                let cleanup = self.cleanup_honest();
                return Err(ApateError::invalid_path(
                    "target_already_exists",
                    "destination file already exists and overwrite is forbidden",
                )
                .with_cleanup(cleanup));
            }
            Err(Errno::NOENT) => {}
            Err(e) => {
                let cleanup = self.cleanup_honest();
                return Err(map_rustix_errno(e, "target_statat_before_commit_failed")
                    .with_cleanup(cleanup));
            }
        }

        // Controllable test hook right AFTER parent-path & temp identity checks and right BEFORE
        // `linkat` (exact TOCTOU window audited in R3/R4!).
        #[cfg(test)]
        if let Some(hook) = self.before_commit_linkat.take() {
            hook();
        }

        match linkat(
            &self.parent_fd,
            &self.temp_name,
            &self.parent_fd,
            &self.final_name,
            AtFlags::empty(),
        ) {
            Ok(()) => {
                // Post-`linkat` parent-path re-check (`P1-06-S04-01`, R4):
                // If user-specified `parent_path` changed during the commit window, NEVER report
                // success! Roll back BOTH `final_name` and `temp_name` strictly via `self.parent_fd`
                // and report exact cleanup/residual status.
                if let Err(parent_err) =
                    verify_parent_path_unchanged(&self.parent_path, self.parent_id)
                {
                    let final_cleanup = self.rollback_final_link_in_bound_dir();
                    let temp_cleanup = self.cleanup_honest();
                    let combined = combine_cleanup_reports(&final_cleanup, &temp_cleanup);
                    return Err(parent_err.with_cleanup(combined));
                }

                // Controllable test hook right AFTER first post-`linkat` check and right BEFORE
                // post-commit temp-name cleanup (exact window audited in R5 §3.3).
                #[cfg(test)]
                if let Some(hook) = self.before_temp_unlink_after_commit.take() {
                    hook();
                }

                let temp_cleanup = self.cleanup_honest();

                // Controllable test hook right AFTER post-commit temp-name cleanup and right BEFORE
                // the unconditional final parent-path re-check (R5 §3.3 / §8.2).
                #[cfg(test)]
                if let Some(hook) = self.after_temp_unlink_before_final_check.take() {
                    hook();
                }

                // Unconditional final post-unlink parent-path re-check (`P1-06-S04-01`, R5):
                // ALWAYS execute regardless of whether `temp_cleanup` succeeded or failed. If the
                // user-specified `parent_path` changed, roll back `final_name` strictly via
                // `self.parent_fd`, merge BOTH cleanup reports, and return `Err(parent_err)` —
                // never short-circuiting with IO(7) or claiming successful target delivery.
                if let Err(parent_err) =
                    verify_parent_path_unchanged(&self.parent_path, self.parent_id)
                {
                    let final_cleanup = self.rollback_final_link_in_bound_dir();
                    let combined = combine_cleanup_reports(&final_cleanup, &temp_cleanup);
                    return Err(parent_err.with_cleanup(combined));
                }

                if !temp_cleanup.target_deleted {
                    return Err(ApateError::io(
                        "temp_unlink_after_commit_failed",
                        "failed to remove temporary file after link; verify destination and residual temporary file",
                    )
                    .with_cleanup(temp_cleanup));
                }
                Ok(())
            }
            Err(Errno::EXIST) => {
                let cleanup = self.cleanup_honest();
                Err(ApateError::invalid_path(
                    "target_already_exists",
                    "destination file already exists and overwrite is forbidden",
                )
                .with_cleanup(cleanup))
            }
            Err(e) => {
                let cleanup = self.cleanup_honest();
                let err = if is_rustix_hard_link_unsupported(e) {
                    ApateError::local_copy_required(
                        "atomic_no_overwrite_commit_unsupported",
                        "target filesystem does not support atomic no-overwrite commit (linkat); refusing unsafe rename fallback",
                    )
                } else {
                    map_rustix_errno(e, "temp_commit_linkat_failed")
                };
                Err(err.with_cleanup(cleanup))
            }
        }
    }
}

/// Helper for checking parent directories of single output files (`create --out`, `read-at --out`),
/// rejecting all user symlinks across every ancestor while allowing macOS OS root aliases (`/tmp`, `/var`, `/etc`).
pub fn validate_output_parent_dir(parent: &Path) -> Result<(), ApateError> {
    let clean_parent = strip_trailing_separators(parent);
    if clean_parent.as_os_str().is_empty() {
        return Ok(());
    }
    let _ = validate_export_root_boundary(&clean_parent, false)?;
    Ok(())
}

/// Writes `data` atomically to `final_path` via a `dirfd`-bound `0o600` sibling temporary file
/// without overwriting any existing file or symlink, returning honest `CleanupReport` on failure (`P1-06-S04-01`).
pub fn write_file_atomically_no_overwrite(final_path: &Path, data: &[u8]) -> Result<(), ApateError> {
    #[cfg(not(unix))]
    {
        let _ = (final_path, data);
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative atomic file commit requires Unix dirfd support",
        ))
    }
    #[cfg(unix)]
    {
        #[cfg(test)]
        {
            write_file_atomically_no_overwrite_impl(
                final_path,
                data,
                BoundTempTestHooks::default(),
            )
        }
        #[cfg(not(test))]
        {
            write_file_atomically_no_overwrite_impl(final_path, data)
        }
    }
}

#[cfg(unix)]
fn write_file_atomically_no_overwrite_impl(
    final_path: &Path,
    data: &[u8],
    #[cfg(test)] hooks: BoundTempTestHooks,
) -> Result<(), ApateError> {
    let (mut bound, mut file) =
        BoundTempTarget::create_for_file_path(final_path, "readat", "target_already_exists")?;
    #[cfg(test)]
    {
        bound.before_commit_linkat = hooks.before_commit_linkat;
        bound.before_cleanup_unlinkat = hooks.before_cleanup_unlinkat;
        bound.before_temp_unlink_after_commit = hooks.before_temp_unlink_after_commit;
        bound.after_temp_unlink_before_final_check = hooks.after_temp_unlink_before_final_check;
    }
    if let Err(e) = file.write_all(data) {
        drop(file);
        let cleanup = bound.cleanup_honest();
        return Err(ApateError::from_io_error(&e, "read_at_out_write_failed").with_cleanup(cleanup));
    }
    if let Err(e) = file.sync_all() {
        drop(file);
        let cleanup = bound.cleanup_honest();
        return Err(ApateError::from_io_error(&e, "read_at_out_sync_failed").with_cleanup(cleanup));
    }
    drop(file);
    bound.commit_no_overwrite()
}

/// Validates that an export root directory (or parent directory) and EVERY existing ancestor up to
/// `/` (or relative start) is NOT a user symlink (including trailing-slash paths, existing subdirs
/// beneath a symlinked ancestor, and dangling symlinks) (`P1-06-S04-01`, `P1-06-R2-CARBON-BLK-01`).
///
/// When `allow_missing == true`, missing leaf directories are allowed (for `--plan-only` or
/// `FsExportTargetSink::new` before creation), while still checking all existing ancestors.
pub fn validate_export_root_boundary(root: &Path, allow_missing: bool) -> Result<bool, ApateError> {
    let clean_root = strip_trailing_separators(root);
    if clean_root.as_os_str().is_empty() {
        return Err(ApateError::invalid_path(
            "export_root_empty",
            "export root directory path is empty",
        ));
    }

    // Walk EVERY ancestor up to `/` (or relative start) without stopping at the first existing dir,
    // rejecting any non-system symlink or non-directory ancestor regardless of whether `clean_root`
    // itself already exists.
    let mut anc = clean_root.parent();
    while let Some(p) = anc {
        if p.as_os_str().is_empty() || p == Path::new("/") {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !is_macos_os_root_symlink(p) {
                        return Err(ApateError::invalid_path(
                            "export_root_ancestor_is_symlink",
                            "export root ancestor is a symbolic link",
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(ApateError::invalid_path(
                        "export_root_ancestor_not_dir",
                        "export root ancestor is not a directory",
                    ));
                }
            }
            Err(ae) if ae.kind() == std::io::ErrorKind::NotFound || is_not_a_directory_error(&ae) => {
                // Keep walking up so higher existing ancestors (e.g. a symlink or non-dir) are checked.
            }
            Err(ae) => {
                return Err(ApateError::from_io_error(&ae, "export_root_stat_failed"));
            }
        }
        anc = p.parent();
    }

    match fs::symlink_metadata(&clean_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                if !is_macos_os_root_symlink(&clean_root) {
                    return Err(ApateError::invalid_path(
                        "export_root_is_symlink",
                        "export root directory must not be a symbolic link",
                    ));
                }
            } else if !meta.is_dir() {
                return Err(ApateError::invalid_path(
                    "export_root_not_dir",
                    "export root path exists and is not a directory",
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !allow_missing {
                return Err(ApateError::invalid_path(
                    "target_parent_missing",
                    "destination parent directory does not exist",
                ));
            }
            Ok(false)
        }
        Err(e) if is_not_a_directory_error(&e) => Err(ApateError::invalid_path(
            "export_root_ancestor_not_dir",
            "export root ancestor is not a directory",
        )),
        Err(e) => Err(ApateError::from_io_error(&e, "export_root_stat_failed")),
    }
}

/// Atomic filesystem `ArchiveTargetSink` with kernel `dirfd`-bound parent/temp tracking, mandatory
/// verified readback reopen, and honest automatic `unlinkat` cleanup on Drop (`P1-06-S04-01`).
#[cfg(unix)]
pub struct FsArchiveTargetSink {
    bound: BoundTempTarget,
    file: Option<File>,
    entity_id: Option<EntityIdentity>,
    committed: bool,
}

#[cfg(not(unix))]
pub struct FsArchiveTargetSink {
    _private: (),
}

impl FsArchiveTargetSink {
    /// Creates a new archive target sink. Refuses to overwrite an existing `final_path` or dangling symlink.
    pub fn create_new(final_path: PathBuf) -> Result<Self, ApateError> {
        #[cfg(not(unix))]
        {
            let _ = final_path;
            Err(ApateError::unsupported(
                "dirfd_relative_fs_unsupported",
                "directory-handle-relative archive target operations require Unix dirfd support",
            ))
        }
        #[cfg(unix)]
        {
            let clean_final = strip_trailing_separators(&final_path);
            let existing_eid = entity_identity_no_follow(&clean_final);
            let (bound, file) = BoundTempTarget::create_for_file_path(
                &final_path,
                "archive",
                "archive_target_already_exists",
            )?;
            Ok(Self {
                bound,
                file: Some(file),
                entity_id: existing_eid,
                committed: false,
            })
        }
    }
}

#[cfg(unix)]
impl ArchiveTargetSink for FsArchiveTargetSink {
    fn entity_id(&self) -> Option<EntityIdentity> {
        self.entity_id.clone()
    }

    fn supports_readback(&self) -> bool {
        true
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| ApateError::io("archive_sink_closed", "archive sink is already closed"))?;
        f.write_all(buf)
            .map_err(|e| ApateError::from_io_error(&e, "archive_write_failed"))
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| ApateError::io("archive_sink_closed", "archive sink is already closed"))?;
        f.flush()
            .map_err(|e| ApateError::from_io_error(&e, "archive_flush_failed"))?;
        f.sync_all()
            .map_err(|e| ApateError::from_io_error(&e, "archive_sync_failed"))
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        if let Some(f) = self.file.take() {
            f.sync_all()
                .map_err(|e| ApateError::from_io_error(&e, "archive_sync_failed"))?;
            drop(f);
        }
        // Independently reopen the `dirfd`-bound temporary file read-only with O_NOFOLLOW!
        let reader = self.bound.reopen_readonly_verified()?;
        Ok(Some(Arc::new(reader)))
    }

    fn commit(&mut self) -> Result<(), ApateError> {
        match self.bound.commit_no_overwrite() {
            Ok(()) => {
                self.committed = true;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.file = None;
        self.bound.cleanup_honest()
    }
}

#[cfg(not(unix))]
impl ArchiveTargetSink for FsArchiveTargetSink {
    fn entity_id(&self) -> Option<EntityIdentity> {
        None
    }
    fn supports_readback(&self) -> bool {
        false
    }
    fn write_all(&mut self, _buf: &[u8]) -> Result<(), ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative archive target operations require Unix dirfd support",
        ))
    }
    fn flush(&mut self) -> Result<(), ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative archive target operations require Unix dirfd support",
        ))
    }
    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative archive target operations require Unix dirfd support",
        ))
    }
    fn commit(&mut self) -> Result<(), ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative archive target operations require Unix dirfd support",
        ))
    }
    fn abort_and_cleanup(&mut self) -> CleanupReport {
        CleanupReport::failed(ApateErrorCode::Unsupported)
    }
}

#[cfg(unix)]
impl Drop for FsArchiveTargetSink {
    fn drop(&mut self) {
        if !self.committed {
            self.file = None;
            let _ = self.bound.cleanup_honest();
        }
    }
}

/// Validates and splits a sanitized relative path beneath `root` without allowing traversal.
fn validate_rel_segments(rel_path: &str) -> Result<Vec<&str>, ApateError> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(ApateError::invalid_path(
            "unsafe_export_rel_path",
            "export relative path is empty or absolute",
        ));
    }
    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') || seg.contains('\0') {
            return Err(ApateError::invalid_path(
                "unsafe_export_path_segment",
                "export relative path contains forbidden traversal segment",
            ));
        }
        let seg_path = Path::new(seg);
        let mut comps = seg_path.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => segments.push(seg),
            _ => {
                return Err(ApateError::invalid_path(
                    "unsafe_export_path_component",
                    "export segment is not a normal filename component",
                ));
            }
        }
    }
    Ok(segments)
}

/// Validates and joins a sanitized relative path beneath `root` without allowing traversal.
fn safe_join_under_root(root: &Path, rel_path: &str) -> Result<PathBuf, ApateError> {
    let segments = validate_rel_segments(rel_path)?;
    let mut joined = root.to_path_buf();
    for seg in segments {
        joined.push(seg);
    }
    Ok(joined)
}

#[cfg(unix)]
struct FsExportFileWriter {
    bound: BoundTempTarget,
    file: Option<File>,
    finished: bool,
}

#[cfg(unix)]
impl ExportFileWriter for FsExportFileWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| ApateError::io("export_writer_closed", "export writer is closed"))?;
        f.write_all(buf)
            .map_err(|e| ApateError::from_io_error(&e, "export_file_write_failed"))
    }

    fn commit(mut self: Box<Self>) -> Result<(), ApateError> {
        if let Some(f) = self.file.take() {
            if let Err(e) = f.sync_all() {
                drop(f);
                let cleanup = self.bound.cleanup_honest();
                self.finished = true;
                return Err(
                    ApateError::from_io_error(&e, "export_file_sync_failed").with_cleanup(cleanup),
                );
            }
            drop(f);
        }
        let res = self.bound.commit_no_overwrite();
        self.finished = true;
        res
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.file = None;
        self.finished = true;
        self.bound.cleanup_honest()
    }
}

#[cfg(unix)]
impl Drop for FsExportFileWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.file = None;
            let _ = self.bound.cleanup_honest();
        }
    }
}

/// Strictly read-only, segment-by-segment file/target existence check beneath a validated `root`.
/// Refuses any intermediate or leaf symlink (including dangling symlinks) or non-directory
/// intermediate component with `INVALID_PATH(15)`.
fn probe_target_exists_rejecting_symlinks(
    root: &Path,
    target_rel_path: &str,
) -> Result<bool, ApateError> {
    let segments = validate_rel_segments(target_rel_path)?;
    let mut cur = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == segments.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ApateError::invalid_path(
                        "export_target_symlink_forbidden",
                        "refusing to traverse or target existing symlink under export root",
                    ));
                }
                if is_last {
                    return Ok(true);
                }
                if !meta.is_dir() {
                    return Err(ApateError::invalid_path(
                        "export_dir_path_not_dir",
                        "non-directory exists along export directory path",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(ApateError::from_io_error(&e, "export_probe_stat_failed")),
        }
    }
    Ok(false)
}

/// Strictly read-only, segment-by-segment directory boundary check beneath a validated `root`.
/// Refuses any symlink (intermediate, leaf, or dangling) or non-directory entry with
/// `INVALID_PATH(15)`. Allows missing or real directories without creating or modifying anything.
fn probe_dir_rejecting_symlinks(root: &Path, target_rel_path: &str) -> Result<(), ApateError> {
    let segments = validate_rel_segments(target_rel_path)?;
    let mut cur = root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ApateError::invalid_path(
                        "export_target_symlink_forbidden",
                        "refusing to traverse or target existing symlink under export root",
                    ));
                }
                if !meta.is_dir() {
                    return Err(ApateError::invalid_path(
                        "export_dir_path_not_dir",
                        "non-directory exists where export directory is required",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(ApateError::from_io_error(&e, "export_probe_stat_failed")),
        }
    }
    Ok(())
}

/// Strictly read-only destination probe for `--plan-only` / `--dry-run` (`P1-06-S03-01`).
/// Never creates directories or files and never modifies timestamps or contents.
pub struct FsReadonlyTargetProbe {
    root: PathBuf,
    root_exists: bool,
}

impl FsReadonlyTargetProbe {
    pub fn new(root: PathBuf) -> Result<Self, ApateError> {
        let clean_root = strip_trailing_separators(&root);
        #[cfg(windows)]
        win_export::preflight(&clean_root)?;
        let root_exists = validate_export_root_boundary(&clean_root, true)?;
        Ok(Self {
            root: clean_root,
            root_exists,
        })
    }
}

impl ExistingTargetProbe for FsReadonlyTargetProbe {
    fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
        if !self.root_exists {
            let _ = validate_rel_segments(target_rel_path)?;
            return Ok(false);
        }
        probe_target_exists_rejecting_symlinks(&self.root, target_rel_path)
    }

    fn check_dir_readonly(&self, target_rel_path: &str) -> Result<(), ApateError> {
        if !self.root_exists {
            let _ = validate_rel_segments(target_rel_path)?;
            return Ok(());
        }
        probe_dir_rejecting_symlinks(&self.root, target_rel_path)
    }

    fn target_entity_id(&self, target_rel_path: &str) -> Option<EntityIdentity> {
        if !self.root_exists {
            return None;
        }
        let full = safe_join_under_root(&self.root, target_rel_path).ok()?;
        entity_identity_for_existing_path(&full)
    }
}

/// Filesystem `ExportTargetSink` holding a kernel `OwnedFd` to the validated export root
/// directory and executing every subdir creation, probe, temp file open, commit (`linkat`),
/// and cleanup (`unlinkat`) relative to held directory handles (`P1-06-S04-01`).
#[cfg(unix)]
pub struct FsExportTargetSink {
    root: PathBuf,
    root_fd: OwnedFd,
    root_id: FileId,
}

#[cfg(windows)]
#[path = "win_export.rs"]
mod win_export;
#[cfg(windows)]
pub use win_export::FsExportTargetSink;

#[cfg(not(any(unix, windows)))]
pub struct FsExportTargetSink {
    _private: (),
}

#[cfg(not(windows))]
impl FsExportTargetSink {
    pub fn new(root: PathBuf) -> Result<Self, ApateError> {
        #[cfg(not(unix))]
        {
            let _ = root;
            Err(ApateError::unsupported(
                "dirfd_relative_fs_unsupported",
                "directory-handle-relative export target operations require Unix dirfd support",
            ))
        }
        #[cfg(unix)]
        {
            let clean_root = strip_trailing_separators(&root);
            let (root_fd, root_id) = open_or_create_validated_dir_fd(&clean_root)?;
            Ok(Self {
                root: clean_root,
                root_fd,
                root_id,
            })
        }
    }

    #[cfg(unix)]
    fn verify_root_unchanged(&self) -> Result<(), ApateError> {
        verify_parent_path_unchanged(&self.root, self.root_id)
    }

    #[cfg(all(test, unix))]
    fn begin_file_concrete(
        &mut self,
        target_rel_path: &str,
    ) -> Result<Box<FsExportFileWriter>, ApateError> {
        self.verify_root_unchanged()?;
        let segments = validate_rel_segments(target_rel_path)?;
        let (file_seg, parent_segs) = segments.split_last().ok_or_else(|| {
            ApateError::invalid_path("unsafe_export_rel_path", "export file path is empty")
        })?;
        let (parent_fd, parent_id) =
            ensure_subdir_fd_no_symlinks(&self.root_fd, self.root_id, parent_segs)?;
        let mut parent_path = self.root.clone();
        for seg in parent_segs {
            parent_path.push(seg);
        }
        let (bound, file) = BoundTempTarget::create_in_dir(
            parent_path,
            parent_fd,
            parent_id,
            (*file_seg).to_owned(),
            "export",
            "export_target_already_exists",
        )?;
        Ok(Box::new(FsExportFileWriter {
            bound,
            file: Some(file),
            finished: false,
        }))
    }
}

#[cfg(unix)]
impl ExportTargetSink for FsExportTargetSink {
    fn exists(&self, target_rel_path: &str) -> Result<bool, ApateError> {
        self.verify_root_unchanged()?;
        probe_target_exists_under_dirfd(&self.root_fd, target_rel_path)
    }

    fn create_dir(&mut self, target_rel_path: &str) -> Result<(), ApateError> {
        self.verify_root_unchanged()?;
        let segments = validate_rel_segments(target_rel_path)?;
        let _ = ensure_subdir_fd_no_symlinks(&self.root_fd, self.root_id, &segments)?;
        Ok(())
    }

    fn begin_file(
        &mut self,
        target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        self.verify_root_unchanged()?;
        let segments = validate_rel_segments(target_rel_path)?;
        let (file_seg, parent_segs) = segments.split_last().ok_or_else(|| {
            ApateError::invalid_path("unsafe_export_rel_path", "export file path is empty")
        })?;
        let (parent_fd, parent_id) =
            ensure_subdir_fd_no_symlinks(&self.root_fd, self.root_id, parent_segs)?;
        let mut parent_path = self.root.clone();
        for seg in parent_segs {
            parent_path.push(seg);
        }
        let (bound, file) = BoundTempTarget::create_in_dir(
            parent_path,
            parent_fd,
            parent_id,
            (*file_seg).to_owned(),
            "export",
            "export_target_already_exists",
        )?;
        Ok(Box::new(FsExportFileWriter {
            bound,
            file: Some(file),
            finished: false,
        }))
    }

    fn target_entity_id(&self, target_rel_path: &str) -> Option<EntityIdentity> {
        target_entity_id_under_dirfd(&self.root_fd, target_rel_path)
    }
}

#[cfg(not(any(unix, windows)))]
impl ExportTargetSink for FsExportTargetSink {
    fn exists(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative export target operations require Unix dirfd support",
        ))
    }
    fn create_dir(&mut self, _target_rel_path: &str) -> Result<(), ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative export target operations require Unix dirfd support",
        ))
    }
    fn begin_file(
        &mut self,
        _target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        Err(ApateError::unsupported(
            "dirfd_relative_fs_unsupported",
            "directory-handle-relative export target operations require Unix dirfd support",
        ))
    }
}

/// Scans CLI input paths into `SourceInput` items WITHOUT EVER following symlinks on either
/// ancestors or leaf entries (`SPEC.md §6.3`, `P1-06-R2-CARBON-BLK-01`).
///
/// - Any non-system symlink ancestor (e.g. `/Volumes/Macintosh HD/...`, `<sym>/file`) is
///   immediately rejected with `INVALID_PATH(15)` with 0 opens and 0 content reads.
/// - A leaf symlink itself (including `<dir_symlink>/`) is recorded as
///   `SourceInputKind::Symlink` (`SYMLINK_NOT_SUPPORTED`) with 0 opens and 0 content reads.
pub fn collect_source_inputs(inputs: &[PathBuf]) -> Result<Vec<SourceInput>, ApateError> {
    let mut sources: Vec<SourceInput> = Vec::new();
    for raw_input_path in inputs {
        let input_path = strip_trailing_separators(raw_input_path);
        if input_path.as_os_str().is_empty() {
            return Err(ApateError::invalid_path(
                "input_path_empty",
                "input source path is empty",
            ));
        }

        // Validate EVERY ancestor component WITHOUT following symlinks BEFORE stat'ing leaf!
        validate_source_ancestors_no_follow(&input_path)?;

        let lmeta = fs::symlink_metadata(&input_path).map_err(|e| {
            if is_not_a_directory_error(&e) {
                ApateError::invalid_path(
                    "source_ancestor_not_dir",
                    "input source ancestor is not a directory",
                )
            } else {
                ApateError::from_io_error(&e, "input_stat_failed")
            }
        })?;
        if has_trailing_separator(raw_input_path)
            && !lmeta.file_type().is_symlink()
            && !lmeta.is_dir()
        {
            return Err(ApateError::invalid_path(
                "input_trailing_separator_not_dir",
                "input path ends with directory separator but is not a directory",
            ));
        }
        let base_name = input_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                ApateError::invalid_path(
                    "input_missing_utf8_name",
                    "input path must have a valid UTF-8 filename",
                )
            })?
            .to_owned();

        if lmeta.file_type().is_symlink() {
            sources.push(SourceInput {
                rel_path: base_name,
                kind: SourceInputKind::Symlink,
                entity_id: None,
            });
            continue;
        }

        if lmeta.is_file() {
            let mtime = file_mtime_unix_ms(&lmeta);
            let ds = Arc::new(FsDataSource::from_validated(input_path.clone(), &lmeta));
            let eid = ds.entity_id();
            sources.push(SourceInput {
                rel_path: base_name,
                kind: SourceInputKind::File {
                    data: ds,
                    mime: None,
                    mtime_unix_ms: mtime,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: eid,
            });
            continue;
        }

        if lmeta.is_dir() {
            // Walk directory strictly with follow_links(false).
            for entry_res in WalkDir::new(&input_path).follow_links(false) {
                let entry = entry_res.map_err(|_| {
                    ApateError::io("input_walk_failed", "failed traversing input directory")
                })?;
                let rel_suffix = entry.path().strip_prefix(&input_path).map_err(|_| {
                    ApateError::invalid_path("walk_strip_prefix_failed", "relative path derivation failed")
                })?;

                let rel_path = if rel_suffix.as_os_str().is_empty() {
                    base_name.clone()
                } else {
                    let mut parts = vec![base_name.clone()];
                    for comp in rel_suffix.components() {
                        match comp {
                            Component::Normal(s) => {
                                let seg = s.to_str().ok_or_else(|| {
                                    ApateError::invalid_path(
                                        "non_utf8_filename",
                                        "input contains a non-UTF-8 path segment",
                                    )
                                })?;
                                parts.push(seg.to_owned());
                            }
                            _ => {
                                return Err(ApateError::invalid_path(
                                    "unexpected_walk_component",
                                    "unexpected path component during input traversal",
                                ));
                            }
                        }
                    }
                    parts.join("/")
                };

                if entry.path_is_symlink() {
                    sources.push(SourceInput {
                        rel_path,
                        kind: SourceInputKind::Symlink,
                        entity_id: None,
                    });
                } else if entry.file_type().is_dir() {
                    sources.push(SourceInput {
                        rel_path,
                        kind: SourceInputKind::Dir,
                        entity_id: entity_identity_no_follow(entry.path()),
                    });
                } else if entry.file_type().is_file() {
                    let emeta = fs::symlink_metadata(entry.path())
                        .map_err(|e| ApateError::from_io_error(&e, "input_entry_stat_failed"))?;
                    if emeta.file_type().is_symlink() {
                        sources.push(SourceInput {
                            rel_path,
                            kind: SourceInputKind::Symlink,
                            entity_id: None,
                        });
                        continue;
                    }
                    let mtime = file_mtime_unix_ms(&emeta);
                    let ds = Arc::new(FsDataSource::from_validated(
                        entry.path().to_path_buf(),
                        &emeta,
                    ));
                    let eid = ds.entity_id();
                    sources.push(SourceInput {
                        rel_path,
                        kind: SourceInputKind::File {
                            data: ds,
                            mime: None,
                            mtime_unix_ms: mtime,
                            capture_unix_ms: None,
                            thumbnail: None,
                        },
                        entity_id: eid,
                    });
                }
            }
        }
    }
    Ok(sources)
}

fn file_mtime_unix_ms(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).ok(),
        Err(err) => i64::try_from(err.duration().as_millis()).ok().map(|v| -v),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!(
                "apate_fsio_test_{tag}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn p106_s04_01_dirfd_toctou_hooks_and_honest_cleanup_across_create_export_and_read_at() {
        use std::os::unix::fs::PermissionsExt;

        let td = TestDir::new("dirfd_toctou");

        // Helper to restore writable mode before TempDir drop.
        struct ChmodRestore(PathBuf);
        impl Drop for ChmodRestore {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }

        // =========================================================================
        // 1. WINDOW 1 (after identity check, right BEFORE `unlinkat`) across EXPORT,
        //    CREATE, and READ-AT --out:
        //    Replace orig_dir with a brand-new dir containing a SAME-NAMED sentinel
        //    file (`orig_dir/<temp_name>`). `cleanup_honest()` via `parent_fd` MUST
        //    delete ONLY `moved_dir/<temp_name>` and leave `orig_dir/<temp_name>`
        //    100% untouched!
        // =========================================================================

        // 1a. EXPORT (`FsExportFileWriter`) — Window 1 before `unlinkat`
        {
            let orig_dir = td.0.join("w1_exp_orig");
            let moved_dir = td.0.join("w1_exp_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("secret.bin").unwrap();
            writer.write_all(b"EXPORT_SENSITIVE_PLAINTEXT").unwrap();
            let temp_name = writer.bound.temp_name.clone();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let tname_c = temp_name.clone();
            writer.bound.before_cleanup_unlinkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join(&tname_c), b"REPLACEMENT_DIR_SENTINEL_DO_NOT_DELETE").unwrap();
            }));

            let report = writer.abort_and_cleanup();
            assert_eq!(report, CleanupReport::deleted());
            // Real temp file in moved_dir was ACTUALLY deleted via `parent_fd`!
            assert!(!moved_dir.join(&temp_name).exists());
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            // Replacement directory's same-named sentinel file is 100% UNTOUCHED!
            assert_eq!(
                fs::read(orig_dir.join(&temp_name)).unwrap(),
                b"REPLACEMENT_DIR_SENTINEL_DO_NOT_DELETE"
            );
        }

        // 1b. CREATE (`FsArchiveTargetSink`) — Window 1 before `unlinkat`
        {
            let orig_dir = td.0.join("w1_create_orig");
            let moved_dir = td.0.join("w1_create_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"ARCHIVE_TEMP_BYTES").unwrap();
            let temp_name = sink.bound.temp_name.clone();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let tname_c = temp_name.clone();
            sink.bound.before_cleanup_unlinkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join(&tname_c), b"CREATE_REPLACEMENT_SENTINEL").unwrap();
            }));

            let report = sink.abort_and_cleanup();
            assert_eq!(report, CleanupReport::deleted());
            assert!(!moved_dir.join(&temp_name).exists());
            assert_eq!(
                fs::read(orig_dir.join(&temp_name)).unwrap(),
                b"CREATE_REPLACEMENT_SENTINEL"
            );
        }

        // 1c. READ-AT `--out` (`BoundTempTarget` / `write_file_atomically_no_overwrite`) —
        //     Window 1 before `unlinkat` (triggered when final target already exists at commit time!)
        {
            let orig_dir = td.0.join("w1_ra_orig");
            let moved_dir = td.0.join("w1_ra_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let final_p = orig_dir.join("slice.bin");
            let (mut bound, mut f) = BoundTempTarget::create_for_file_path(
                &final_p,
                "readat",
                "target_already_exists",
            )
            .unwrap();
            f.write_all(b"READAT_PLAINTEXT").unwrap();
            drop(f);
            let temp_name = bound.temp_name.clone();
            // Create conflicting target so commit fails and invokes cleanup_honest().
            fs::write(&final_p, b"PREEXISTING_SLICE").unwrap();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let tname_c = temp_name.clone();
            bound.before_cleanup_unlinkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join(&tname_c), b"READAT_REPLACEMENT_SENTINEL").unwrap();
            }));

            let err = bound.commit_no_overwrite().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(!moved_dir.join(&temp_name).exists());
            assert_eq!(fs::read(moved_dir.join("slice.bin")).unwrap(), b"PREEXISTING_SLICE");
            assert_eq!(
                fs::read(orig_dir.join(&temp_name)).unwrap(),
                b"READAT_REPLACEMENT_SENTINEL"
            );
        }

        // =========================================================================
        // 2. WINDOW 2 (after `verify_parent_path_unchanged`, right BEFORE `linkat`)
        //    across EXPORT (including nested subdir), CREATE, and READ-AT --out:
        //    Swap `orig_dir` -> `moved_dir` and place a new replacement `orig_dir`
        //    containing a sentinel file (`keep.txt` / same-named target).
        //    MUST NEVER write into replacement `orig_dir` AND MUST return EXPLICIT
        //    FAILURE (`Err(InvalidPath / 15)`) after rolling back `final_name` and
        //    `temp_name` strictly via `parent_fd` (never counting as success!)!
        // =========================================================================

        // 2a. EXPORT (`FsExportFileWriter`, nested subdir) — Window 2 writable moved dir ->
        //     explicit Err(InvalidPath), replacement dir 0 writes, moved dir rolled back to 0 files!
        {
            let orig_dir = td.0.join("w2_exp_orig");
            let moved_dir = td.0.join("w2_exp_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("sub/payload.bin").unwrap();
            writer.write_all(b"EXPORT_COMMIT_DATA").unwrap();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            writer.bound.before_commit_linkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir_all(orig_c.join("sub")).unwrap();
                fs::write(orig_c.join("sub/keep.txt"), b"KEEP_REPLACEMENT").unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            // Replacement `orig_dir/sub` MUST have ZERO new files and `keep.txt` untouched!
            assert!(!orig_dir.join("sub/payload.bin").exists());
            assert_eq!(
                fs::read(orig_dir.join("sub/keep.txt")).unwrap(),
                b"KEEP_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(orig_dir.join("sub")).unwrap().count(), 1);
            // Bound `parent_fd` (`moved_dir/sub`) rolled back BOTH `payload.bin` AND `.tmp` (0 residue)!
            assert!(!moved_dir.join("sub/payload.bin").exists());
            assert!(fs::read_dir(moved_dir.join("sub")).unwrap().next().is_none());
        }

        // 2b. CREATE (`FsArchiveTargetSink`) — Window 2 writable moved dir ->
        //     explicit Err(InvalidPath), replacement `out.apate` untouched, moved dir 0 files!
        {
            let orig_dir = td.0.join("w2_create_orig");
            let moved_dir = td.0.join("w2_create_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"APATE_ARCHIVE_DATA").unwrap();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            sink.bound.before_commit_linkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("out.apate"), b"PREEXISTING_IN_REPLACEMENT").unwrap();
            }));

            let err = sink.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            // Replacement dir's `out.apate` MUST be 100% untouched!
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"PREEXISTING_IN_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            // Bound `parent_fd` (`moved_dir`) rolled back cleanly with 0 files!
            assert!(!moved_dir.join("out.apate").exists());
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
        }

        // 2c. READ-AT `--out` (`write_file_atomically_no_overwrite_impl`) — Window 2 writable moved dir ->
        //     explicit Err(InvalidPath), replacement dir untouched, moved dir 0 files!
        {
            let orig_dir = td.0.join("w2_ra_orig");
            let moved_dir = td.0.join("w2_ra_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("sentinel.txt"), b"RA_REPLACEMENT_SENTINEL").unwrap();
            });
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"READAT_COMMIT_DATA",
                BoundTempTestHooks {
                    before_commit_linkat: Some(hook),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(!orig_dir.join("out.bin").exists());
            assert_eq!(
                fs::read(orig_dir.join("sentinel.txt")).unwrap(),
                b"RA_REPLACEMENT_SENTINEL"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert!(!moved_dir.join("out.bin").exists());
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
        }

        // 2d. WINDOW 2 + rollback revocation (moved dir becomes `chmod 0555` before rollback unlink) ->
        //     explicit Err(InvalidPath / 15) with CONSERVATIVE target_deleted=false,
        //     residual_bytes_possible=true, replacement dir 0 writes!
        {
            let orig_dir = td.0.join("w2d_ro_orig");
            let moved_dir = td.0.join("w2d_ro_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let commit_hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("keep.txt"), b"RO_REPLACEMENT_SAFE").unwrap();
            });
            let moved_c2 = moved_dir.clone();
            let cleanup_hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                // Revoke write permission on moved_dir right before temp unlink during rollback!
                fs::set_permissions(&moved_c2, fs::Permissions::from_mode(0o555)).unwrap();
            });
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"ROLLBACK_FAIL_DATA",
                BoundTempTestHooks {
                    before_commit_linkat: Some(commit_hook),
                    before_cleanup_unlinkat: Some(cleanup_hook),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            // Replacement dir untouched; moved_dir has rolled-back final absent and 1 leftover temp!
            assert!(!orig_dir.join("out.bin").exists());
            assert_eq!(fs::read(orig_dir.join("keep.txt")).unwrap(), b"RO_REPLACEMENT_SAFE");
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert!(!moved_dir.join("out.bin").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 1);
        }

        // 2e. WINDOW 2 + moved dir already `chmod 0555` before `linkat` ->
        //     `linkat` fails with EACCES -> Err(ReauthRequired / 9), conservative residual report,
        //     replacement dir 0 writes!
        {
            let orig_dir = td.0.join("w2e_ro_orig");
            let moved_dir = td.0.join("w2e_ro_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("payload.bin").unwrap();
            writer.write_all(b"RO_LINKAT_FAIL").unwrap();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            writer.bound.before_commit_linkat = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::set_permissions(&moved_c, fs::Permissions::from_mode(0o555)).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("keep.txt"), b"RO_LINKAT_REPLACEMENT").unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::ReauthRequired);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(!orig_dir.join("payload.bin").exists());
            assert_eq!(
                fs::read(orig_dir.join("keep.txt")).unwrap(),
                b"RO_LINKAT_REPLACEMENT"
            );
            assert!(!moved_dir.join("payload.bin").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 1);
        }

        // =========================================================================
        // 2f–2i. WINDOW 3 (after first post-`linkat` parent check passed, right
        //        BEFORE/AFTER post-commit temp-name cleanup — R5 §3.3/§8.2):
        //        Prove that temp-cleanup failure NEVER short-circuits before the
        //        unconditional final parent-path re-check & `rollback_final_link`
        //        across ALL THREE write paths (`export`, `create`, `read-at --out`)!
        // =========================================================================

        // 2f. Post-commit parent move + `chmod 0555` right BEFORE temp unlink across
        //     EXPORT (nested subdir), CREATE, and READ-AT --out:
        //     `cleanup_honest()` fails with EACCES, yet commit MUST NOT early-return IO(7);
        //     it MUST execute final parent check -> Err(InvalidPath / 15), attempt
        //     `rollback_final_link_in_bound_dir()`, conservatively report
        //     target_deleted=false, residual_bytes_possible=true, cleanup_error=ReauthRequired,
        //     leave replacement dir/sentinel 100% untouched, and match on-disk residue (2 files).
        // 2f-export
        {
            let orig_dir = td.0.join("w2f_exp_orig");
            let moved_dir = td.0.join("w2f_exp_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("sub/payload.bin").unwrap();
            writer.write_all(b"W2F_EXPORT_DATA").unwrap();
            let _restore = ChmodRestore(moved_dir.join("sub"));

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            writer.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::set_permissions(moved_c.join("sub"), fs::Permissions::from_mode(0o555))
                    .unwrap();
                fs::create_dir_all(orig_c.join("sub")).unwrap();
                fs::write(orig_c.join("sub/payload.bin"), b"W2F_EXP_REPLACEMENT").unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.reason, "target_parent_identity_changed");
            assert!(!err.safe_message.to_ascii_lowercase().contains("success"));
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert_eq!(
                fs::read(orig_dir.join("sub/payload.bin")).unwrap(),
                b"W2F_EXP_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(orig_dir.join("sub")).unwrap().count(), 1);
            // Both final_name and temp_name remain in chmod-0555 moved_dir/sub (exact match!).
            assert!(moved_dir.join("sub/payload.bin").exists());
            assert_eq!(fs::read_dir(moved_dir.join("sub")).unwrap().count(), 2);
        }

        // 2f-create
        {
            let orig_dir = td.0.join("w2f_create_orig");
            let moved_dir = td.0.join("w2f_create_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"W2F_CREATE_DATA").unwrap();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            sink.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::set_permissions(&moved_c, fs::Permissions::from_mode(0o555)).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("out.apate"), b"W2F_CREATE_REPLACEMENT").unwrap();
            }));

            let err = sink.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.reason, "target_parent_identity_changed");
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"W2F_CREATE_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert!(moved_dir.join("out.apate").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 2);
        }

        // 2f-read-at
        {
            let orig_dir = td.0.join("w2f_ra_orig");
            let moved_dir = td.0.join("w2f_ra_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"W2F_READAT_DATA",
                BoundTempTestHooks {
                    before_temp_unlink_after_commit: Some(Box::new(move || {
                        fs::rename(&orig_c, &moved_c).unwrap();
                        fs::set_permissions(&moved_c, fs::Permissions::from_mode(0o555)).unwrap();
                        fs::create_dir(&orig_c).unwrap();
                        fs::write(orig_c.join("out.bin"), b"W2F_RA_REPLACEMENT").unwrap();
                    })),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.reason, "target_parent_identity_changed");
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert_eq!(
                fs::read(orig_dir.join("out.bin")).unwrap(),
                b"W2F_RA_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert!(moved_dir.join("out.bin").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 2);
        }

        // 2g. Temp-name cleanup FAILS (EACCES during `cleanup_honest` or temp swap), AND
        //     parent dir moved, AND bound dir IS writable when final re-check runs across
        //     ALL THREE write paths (`export`, `create`, `read-at --out`):
        //     Proves `rollback_final_link_in_bound_dir()` ACTUALLY unlinks `final_name` via
        //     `parent_fd` (0 final residue in `moved_dir`!), returns Err(InvalidPath / 15),
        //     `combine_cleanup_reports` conservatively reports target_deleted=false,
        //     residual_bytes_possible=true (because temp_name was not deleted), and replacement
        //     dir (including same-named sentinel) is 100% untouched!
        // 2g-export (nested subdir, EACCES on temp unlink then writable before final rollback)
        {
            let orig_dir = td.0.join("w2g_exp_orig");
            let moved_dir = td.0.join("w2g_exp_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("sub/payload.bin").unwrap();
            writer.write_all(b"W2G_EXPORT_DATA").unwrap();
            let temp_name = writer.bound.temp_name.clone();
            let _restore = ChmodRestore(moved_dir.join("sub"));

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            writer.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::set_permissions(moved_c.join("sub"), fs::Permissions::from_mode(0o555))
                    .unwrap();
                fs::create_dir_all(orig_c.join("sub")).unwrap();
                fs::write(orig_c.join("sub/payload.bin"), b"W2G_EXP_REPLACEMENT").unwrap();
            }));
            let moved_c2 = moved_dir.clone();
            writer.bound.after_temp_unlink_before_final_check = Some(Box::new(move || {
                fs::set_permissions(moved_c2.join("sub"), fs::Permissions::from_mode(0o755))
                    .unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            // `final_name` WAS genuinely rolled back via `parent_fd` (0 final residue!);
            // ONLY the uncleaned `temp_name` remains in moved_dir/sub!
            assert!(!moved_dir.join("sub/payload.bin").exists());
            assert!(moved_dir.join("sub").join(&temp_name).exists());
            assert_eq!(fs::read_dir(moved_dir.join("sub")).unwrap().count(), 1);
            assert_eq!(
                fs::read(orig_dir.join("sub/payload.bin")).unwrap(),
                b"W2G_EXP_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(orig_dir.join("sub")).unwrap().count(), 1);
        }

        // 2g-create (EACCES on temp unlink then writable before final rollback)
        {
            let orig_dir = td.0.join("w2g_create_orig");
            let moved_dir = td.0.join("w2g_create_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"W2G_CREATE_DATA").unwrap();
            let temp_name = sink.bound.temp_name.clone();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            sink.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::set_permissions(&moved_c, fs::Permissions::from_mode(0o555)).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("out.apate"), b"W2G_CREATE_REPLACEMENT").unwrap();
            }));
            let moved_c2 = moved_dir.clone();
            sink.bound.after_temp_unlink_before_final_check = Some(Box::new(move || {
                fs::set_permissions(&moved_c2, fs::Permissions::from_mode(0o755)).unwrap();
            }));

            let err = sink.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(!moved_dir.join("out.apate").exists());
            assert!(moved_dir.join(&temp_name).exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 1);
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"W2G_CREATE_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
        }

        // 2g-read-at (EACCES on temp unlink then writable before final rollback)
        {
            let orig_dir = td.0.join("w2g_ra_orig");
            let moved_dir = td.0.join("w2g_ra_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let _restore = ChmodRestore(moved_dir.clone());

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let moved_c2 = moved_dir.clone();
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"W2G_READAT_DATA",
                BoundTempTestHooks {
                    before_temp_unlink_after_commit: Some(Box::new(move || {
                        fs::rename(&orig_c, &moved_c).unwrap();
                        fs::set_permissions(&moved_c, fs::Permissions::from_mode(0o555)).unwrap();
                        fs::create_dir(&orig_c).unwrap();
                        fs::write(orig_c.join("out.bin"), b"W2G_RA_REPLACEMENT").unwrap();
                    })),
                    after_temp_unlink_before_final_check: Some(Box::new(move || {
                        fs::set_permissions(&moved_c2, fs::Permissions::from_mode(0o755)).unwrap();
                    })),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(!moved_dir.join("out.bin").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 1);
            assert_eq!(
                fs::read(orig_dir.join("out.bin")).unwrap(),
                b"W2G_RA_REPLACEMENT"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
        }

        // 2g-swap (pure real-FS temp swap without any chmod toggle: temp_name replaced with
        // unrelated file while moved_dir stays writable -> cleanup_honest refuses to unlink
        // unrelated file, final check runs and rolls back `final_name` via parent_fd!)
        {
            let orig_dir = td.0.join("w2g_swap_orig");
            let moved_dir = td.0.join("w2g_swap_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("payload.bin").unwrap();
            writer.write_all(b"W2G_SWAP_DATA").unwrap();
            let temp_name = writer.bound.temp_name.clone();

            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let tname_c = temp_name.clone();
            writer.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("payload.bin"), b"W2G_SWAP_REPLACEMENT").unwrap();
                // Move our temp aside & place unrelated file in temp slot -> cleanup_honest fails!
                fs::rename(moved_c.join(&tname_c), moved_c.join("aside.tmp")).unwrap();
                fs::write(moved_c.join(&tname_c), b"UNRELATED_TEMP_SLOT").unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::InvalidPath));
            // `payload.bin` in moved_dir WAS rolled back; unrelated temp slot & replacement untouched!
            assert!(!moved_dir.join("payload.bin").exists());
            assert_eq!(
                fs::read(moved_dir.join(&temp_name)).unwrap(),
                b"UNRELATED_TEMP_SLOT"
            );
            assert_eq!(
                fs::read(orig_dir.join("payload.bin")).unwrap(),
                b"W2G_SWAP_REPLACEMENT"
            );
        }

        // 2h. Parent dir UNCHANGED, `before_temp_unlink_after_commit` sets `chmod 0555` across
        //     ALL THREE write paths (`export`, `create`, `read-at --out`):
        //     Final parent check PASSES, returns Err(IO / 7) with honest non-success wording
        //     (NEVER claims unconditional commit success!), target_deleted=false,
        //     residual_bytes_possible=true, cleanup_error=ReauthRequired.
        // 2h-export
        {
            let orig_dir = td.0.join("w2h_exp_orig");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("payload.bin").unwrap();
            writer.write_all(b"W2H_EXPORT_DATA").unwrap();
            let _restore = ChmodRestore(orig_dir.clone());

            let orig_c = orig_dir.clone();
            writer.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::set_permissions(&orig_c, fs::Permissions::from_mode(0o555)).unwrap();
            }));

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::Io);
            assert_eq!(err.reason, "temp_unlink_after_commit_failed");
            assert!(!err.safe_message.to_ascii_lowercase().contains("success"));
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(orig_dir.join("payload.bin").exists());
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 2);
        }

        // 2h-create
        {
            let orig_dir = td.0.join("w2h_create_orig");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"W2H_CREATE_DATA").unwrap();
            let _restore = ChmodRestore(orig_dir.clone());

            let orig_c = orig_dir.clone();
            sink.bound.before_temp_unlink_after_commit = Some(Box::new(move || {
                fs::set_permissions(&orig_c, fs::Permissions::from_mode(0o555)).unwrap();
            }));

            let err = sink.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::Io);
            assert_eq!(err.reason, "temp_unlink_after_commit_failed");
            assert!(!err.safe_message.to_ascii_lowercase().contains("success"));
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(orig_dir.join("out.apate").exists());
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 2);
        }

        // 2h-read-at
        {
            let orig_dir = td.0.join("w2h_ra_orig");
            fs::create_dir_all(&orig_dir).unwrap();
            let _restore = ChmodRestore(orig_dir.clone());

            let orig_c = orig_dir.clone();
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"W2H_READAT_DATA",
                BoundTempTestHooks {
                    before_temp_unlink_after_commit: Some(Box::new(move || {
                        fs::set_permissions(&orig_c, fs::Permissions::from_mode(0o555)).unwrap();
                    })),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::Io);
            assert_eq!(err.reason, "temp_unlink_after_commit_failed");
            assert!(!err.safe_message.to_ascii_lowercase().contains("success"));
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(orig_dir.join("out.bin").exists());
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 2);
        }

        // 2i. Temp cleanup SUCCEEDS, then parent moves right BEFORE final re-check (writable
        //     moved dir) across EXPORT, CREATE, and READ-AT --out:
        //     `rollback_final_link_in_bound_dir()` deletes `final_name` -> Err(InvalidPath / 15)
        //     with CleanupReport::deleted(), 0 files in moved_dir, replacement dir untouched!
        {
            let orig_dir = td.0.join("w2i_exp_orig");
            let moved_dir = td.0.join("w2i_exp_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("payload.bin").unwrap();
            writer.write_all(b"W2I_EXP_DATA").unwrap();
            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            writer.bound.after_temp_unlink_before_final_check = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("payload.bin"), b"W2I_EXP_REPLACEMENT").unwrap();
            }));
            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            assert_eq!(
                fs::read(orig_dir.join("payload.bin")).unwrap(),
                b"W2I_EXP_REPLACEMENT"
            );
        }
        {
            let orig_dir = td.0.join("w2i_create_orig");
            let moved_dir = td.0.join("w2i_create_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let mut sink = FsArchiveTargetSink::create_new(orig_dir.join("out.apate")).unwrap();
            sink.write_all(b"W2I_CREATE_DATA").unwrap();
            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            sink.bound.after_temp_unlink_before_final_check = Some(Box::new(move || {
                fs::rename(&orig_c, &moved_c).unwrap();
                fs::create_dir(&orig_c).unwrap();
                fs::write(orig_c.join("out.apate"), b"W2I_CREATE_REPLACEMENT").unwrap();
            }));
            let err = sink.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"W2I_CREATE_REPLACEMENT"
            );
        }
        {
            let orig_dir = td.0.join("w2i_ra_orig");
            let moved_dir = td.0.join("w2i_ra_moved");
            fs::create_dir_all(&orig_dir).unwrap();
            let orig_c = orig_dir.clone();
            let moved_c = moved_dir.clone();
            let err = write_file_atomically_no_overwrite_impl(
                &orig_dir.join("out.bin"),
                b"W2I_RA_DATA",
                BoundTempTestHooks {
                    after_temp_unlink_before_final_check: Some(Box::new(move || {
                        fs::rename(&orig_c, &moved_c).unwrap();
                        fs::create_dir(&orig_c).unwrap();
                        fs::write(orig_c.join("out.bin"), b"W2I_RA_REPLACEMENT").unwrap();
                    })),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            assert_eq!(
                fs::read(orig_dir.join("out.bin")).unwrap(),
                b"W2I_RA_REPLACEMENT"
            );
        }

        // =========================================================================
        // 3. Parent moved BEFORE commit (writable vs chmod 0555 revoked) +
        //    Temp vanished/swapped conservative CleanupReport checks!
        // =========================================================================

        // 3a. Parent moved & replaced BEFORE commit (moved dir writable):
        //     commit REFUSES (InvalidPath 15), `unlinkat(&parent_fd)` genuinely deletes temp
        //     from `moved_dir` (0 residual bytes), replacement `orig_dir` 100% untouched!
        {
            let orig_dir = td.0.join("m3a_orig");
            let moved_dir = td.0.join("m3a_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("file.bin").unwrap();
            writer.write_all(b"MOVED_WRITABLE_PLAINTEXT").unwrap();
            fs::rename(&orig_dir, &moved_dir).unwrap();
            fs::create_dir(&orig_dir).unwrap();
            fs::write(orig_dir.join("stay.txt"), b"STAY").unwrap();

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(!orig_dir.join("file.bin").exists());
            assert_eq!(fs::read(orig_dir.join("stay.txt")).unwrap(), b"STAY");
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
        }

        // 3b. Parent moved AND `chmod 0555` (permission revoked!) BEFORE commit:
        //     commit REFUSES (InvalidPath 15), `unlinkat` fails with EACCES ->
        //     CONSERVATIVELY reports target_deleted=false, residual_bytes_possible=true!
        {
            let orig_dir = td.0.join("m3b_orig");
            let moved_dir = td.0.join("m3b_moved");
            let mut sink = FsExportTargetSink::new(orig_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("file.bin").unwrap();
            writer.write_all(b"MOVED_RO_PLAINTEXT").unwrap();
            fs::rename(&orig_dir, &moved_dir).unwrap();
            let _guard = ChmodRestore(moved_dir.clone());
            fs::set_permissions(&moved_dir, fs::Permissions::from_mode(0o555)).unwrap();
            fs::create_dir(&orig_dir).unwrap();

            let err = writer.commit().unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            let cr = err.cleanup.unwrap();
            assert!(!cr.target_deleted);
            assert!(cr.residual_bytes_possible);
            assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));
            assert!(!orig_dir.join("file.bin").exists());
            assert!(!moved_dir.join("file.bin").exists());
            assert_eq!(fs::read_dir(&moved_dir).unwrap().count(), 1);
        }

        // 3c. Temp file moved away (`ENOENT` while `temp_created_on_disk == true`) ->
        //     MUST NOT falsely report `deleted()`!
        {
            let out_dir = td.0.join("m3c_vanished");
            let mut sink = FsExportTargetSink::new(out_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("v.bin").unwrap();
            writer.write_all(b"STOLEN_TEMP").unwrap();
            let temp_name = writer.bound.temp_name.clone();
            fs::rename(out_dir.join(&temp_name), out_dir.join("stolen_copy.tmp")).unwrap();

            let report = writer.abort_and_cleanup();
            assert!(!report.target_deleted);
            assert!(report.residual_bytes_possible);
            assert!(report.cleanup_error.is_some());
            assert_eq!(fs::read(out_dir.join("stolen_copy.tmp")).unwrap(), b"STOLEN_TEMP");
        }

        // 3d. Temp file swapped with unrelated file of different inode inside same dir ->
        //     MUST refuse to unlink the unrelated file and report conservative failure!
        {
            let out_dir = td.0.join("m3d_swapped");
            let mut sink = FsExportTargetSink::new(out_dir.clone()).unwrap();
            let mut writer = sink.begin_file_concrete("s.bin").unwrap();
            writer.write_all(b"ORIG_TEMP").unwrap();
            let temp_name = writer.bound.temp_name.clone();
            fs::rename(out_dir.join(&temp_name), out_dir.join("moved_aside.tmp")).unwrap();
            fs::write(out_dir.join(&temp_name), b"UNRELATED_FILE_IN_TEMP_SLOT").unwrap();

            let report = writer.abort_and_cleanup();
            assert!(!report.target_deleted);
            assert!(report.residual_bytes_possible);
            assert_eq!(report.cleanup_error, Some(ApateErrorCode::InvalidPath));
            // Unrelated file was NOT deleted!
            assert_eq!(
                fs::read(out_dir.join(&temp_name)).unwrap(),
                b"UNRELATED_FILE_IN_TEMP_SLOT"
            );
        }
    }

    #[test]
    fn p106_r2_carbon_blk01_source_two_pass_identity_and_symlink_swap_rejected() {
        let td = TestDir::new("src_swap");
        let real_file = td.0.join("orig.txt");
        fs::write(&real_file, b"hello-pass1").unwrap();

        let sources = collect_source_inputs(std::slice::from_ref(&real_file)).unwrap();
        assert_eq!(sources.len(), 1);
        let ds = match &sources[0].kind {
            SourceInputKind::File { data, .. } => Arc::clone(data),
            _ => panic!("expected file source"),
        };

        // Pass 1 succeeds.
        let mut buf = Vec::new();
        ds.open_stream().unwrap().read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello-pass1");

        // Replace orig.txt with a different file of identical length (new inode!) -> Pass 2 MUST return SourceChanged(12)!
        let alt = td.0.join("alt.txt");
        fs::write(&alt, b"hello-pass2").unwrap();
        fs::rename(&alt, &real_file).unwrap();
        let err_id = ds.open_stream().err().unwrap();
        assert_eq!(err_id.code, ApateErrorCode::SourceChanged);

        // Replace orig.txt with a symlink -> Pass 2 MUST return InvalidPath(15) via O_NOFOLLOW!
        let ext = td.0.join("external.txt");
        fs::write(&ext, b"hello-pass1").unwrap();
        fs::remove_file(&real_file).unwrap();
        symlink(&ext, &real_file).unwrap();
        let err_sym = ds.open_stream().err().unwrap();
        assert_eq!(err_sym.code, ApateErrorCode::InvalidPath);
    }
}
