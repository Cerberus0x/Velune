//! Windows recovery only. Restrict the sink to a brand new local directory.
//! Pin each ancestor without FILE_SHARE_DELETE, inspect the handle itself for
//! reparse points, and publish complete files with a no-replace hard link.
use super::*;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Prefix;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE_POINT: u32 = 0x400;
const SHARE_READ_WRITE: u32 = 3;
type Result<T> = std::result::Result<T, ApateError>;
fn invalid() -> ApateError {
    ApateError::invalid_path(
        "new_local_directory",
        "use a new local folder below an existing parent",
    )
}
fn io(e: std::io::Error) -> ApateError {
    ApateError::from_io_error(&e, "windows_export")
}
fn segment(s: &str) -> Result<()> {
    if s.is_empty()
        || s.ends_with([' ', '.'])
        || s.chars().any(|c| c < ' ' || r#"<>:"/\|?*"#.contains(c))
        || apate_core::is_windows_reserved_name(s)
        || s.encode_utf16().count() > 255
    {
        return Err(invalid());
    }
    Ok(())
}
fn disk(path: &Path) -> Result<u8> {
    if let Some(Component::Prefix(prefix)) = path.components().next() {
        if let Prefix::Disk(drive) = prefix.kind() {
            if apate_win_volume::local_drive(drive) {
                return Ok(drive);
            }
        }
    }
    Err(invalid())
}
fn pin(dir: &Path) -> Result<File> {
    let drive = disk(dir)?;
    let f = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(dir)
        .map_err(io)?;
    let meta = f.metadata().map_err(io)?;
    if !meta.is_dir()
        || meta.file_attributes() & REPARSE_POINT != 0
        || !apate_win_volume::local_handle(&f, drive)
    {
        return Err(invalid());
    }
    Ok(f)
}
fn parents(root: &Path) -> Result<(PathBuf, Vec<File>)> {
    if root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid());
    }
    if !root.is_absolute()
        && matches!(
            root.components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        )
    {
        return Err(invalid());
    }
    let absolute = std::env::current_dir().map_err(io)?.join(root);
    let mut parts = absolute.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || parts.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    for name in parts {
        let Component::Normal(n) = name else {
            return Err(invalid());
        };
        segment(n.to_str().ok_or_else(invalid)?)?;
    }
    let parent = absolute.parent().ok_or_else(invalid)?;
    let mut guards = Vec::new();
    for dir in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        guards.push(pin(dir)?);
    }
    Ok((absolute, guards))
}
pub(super) fn preflight(root: &Path) -> Result<()> {
    let (dir, _guards) = parents(root)?;
    if dir.try_exists().map_err(io)? {
        return Err(invalid());
    }
    Ok(())
}
pub struct FsExportTargetSink {
    root: PathBuf,
    _parents: Vec<File>,
}
impl FsExportTargetSink {
    pub fn new(root: PathBuf) -> Result<Self> {
        let (root, mut guards) = parents(&root)?;
        fs::create_dir(&root).map_err(io)?;
        guards.push(pin(&root)?);
        Ok(Self {
            root,
            _parents: guards,
        })
    }
    fn walk(
        &self,
        rel: &str,
        include_leaf: bool,
        create: bool,
    ) -> Result<Option<(PathBuf, Vec<File>)>> {
        let mut path = self.root.clone();
        let mut guards = Vec::new();
        let parts = validate_rel_segments(rel)?;
        for (index, s) in parts.iter().enumerate() {
            segment(s)?;
            path.push(s);
            if !include_leaf && index + 1 == parts.len() {
                break;
            }
            if !path.try_exists().map_err(io)? {
                if !create {
                    return Ok(None);
                }
                fs::create_dir(&path).map_err(io)?;
            }
            guards.push(pin(&path)?);
        }
        Ok(Some((path, guards)))
    }
}
impl ExportTargetSink for FsExportTargetSink {
    fn exists(&self, path: &str) -> Result<bool> {
        let Some((file, _pins)) = self.walk(path, false, false)? else {
            return Ok(false);
        };
        file.try_exists().map_err(io)
    }
    fn create_dir(&mut self, path: &str) -> Result<()> {
        self.walk(path, true, true)?;
        Ok(())
    }
    fn begin_file(&mut self, path: &str, _mtime: Option<i64>) -> Result<Box<dyn ExportFileWriter>> {
        let (dest, mut guards) = self.walk(path, false, true)?.ok_or_else(invalid)?;
        for dir in &self._parents {
            guards.push(dir.try_clone().map_err(io)?);
        }
        let tmp = dest.with_file_name(make_temp_filename("export")?);
        let drive = disk(&dest)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(1)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(&tmp)
            .map_err(io)?;
        let writer = Box::new(Writer {
            file: Some(file),
            tmp: Some(tmp),
            dest,
            _pins: guards,
        });
        if !apate_win_volume::local_handle(writer.file.as_ref().ok_or_else(invalid)?, drive) {
            return Err(invalid());
        }
        Ok(writer)
    }
}
struct Writer {
    file: Option<File>,
    tmp: Option<PathBuf>,
    dest: PathBuf,
    _pins: Vec<File>,
}
impl Writer {
    fn cleanup(&mut self) -> CleanupReport {
        drop(self.file.take());
        if let Some(tmp) = self.tmp.take() {
            if fs::remove_file(tmp).is_err() {
                return CleanupReport::failed(ApateErrorCode::Io);
            }
        }
        CleanupReport::deleted()
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        self.cleanup();
    }
}
impl ExportFileWriter for Writer {
    fn write_all(&mut self, b: &[u8]) -> Result<()> {
        self.file
            .as_mut()
            .ok_or_else(invalid)?
            .write_all(b)
            .map_err(io)
    }
    fn commit(mut self: Box<Self>) -> Result<()> {
        let r = self
            .file
            .as_ref()
            .ok_or_else(invalid)?
            .sync_all()
            .and_then(|_| {
                fs::hard_link(self.tmp.as_ref().expect("open temporary file"), &self.dest)
            });
        let cleanup = self.cleanup();
        if let Err(e) = r {
            return Err(io(e).with_cleanup(cleanup));
        }
        if cleanup.residual_bytes_possible {
            return Err(
                ApateError::io("incomplete_cleanup", "check output folder").with_cleanup(cleanup)
            );
        }
        Ok(())
    }
    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.cleanup()
    }
}
