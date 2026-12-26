//! Minimal Win32 platform boundary. No network paths or unknown volumes.
#[cfg(any(windows, test))]
fn local_dos_path(path: &[u16], expected: u8) -> bool {
    path.len() >= 7
        && path[..4] == [92, 92, 63, 92]
        && path[5..7] == [58, 92]
        && u8::try_from(path[4])
            .is_ok_and(|c| c.is_ascii_alphabetic() && c.eq_ignore_ascii_case(&expected))
}
#[cfg(windows)]
pub fn local_drive(letter: u8) -> bool {
    use windows_sys::Win32::{
        Storage::FileSystem::GetDriveTypeW,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    if !letter.is_ascii_alphabetic() {
        return false;
    }
    let root = [u16::from(letter), 58, 92, 0];
    // SAFETY: root is a live, NUL-terminated UTF-16 drive root.
    matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK
    )
}
#[cfg(windows)]
pub fn local_handle(file: &std::fs::File, expected: u8) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buf = [0u16; 1024];
    // SAFETY: file lives through the call. The buffer length is given in WCHARs.
    let n = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
    } as usize;
    n > 0 && n < buf.len() && local_dos_path(&buf[..n], expected) && local_drive(expected)
}
#[cfg(test)]
mod tests {
    #[test]
    fn reject_remote_and_changed_mounts() {
        for (s, ok) in [
            (r"\\?\C:\copy", true),
            (r"\\?\D:\copy", false),
            (r"\\?\UNC\host\share", false),
            (r"\\host\share", false),
            (r"\\?\Volume{a}\", false),
        ] {
            assert_eq!(
                super::local_dos_path(&s.encode_utf16().collect::<Vec<_>>(), b'C'),
                ok
            );
        }
    }
}
