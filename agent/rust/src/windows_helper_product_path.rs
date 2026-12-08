//! Conservative, fixed product path boundary. Used only by the opt-in diagnostic service candidate.
//!
//! All handles stay open without delete sharing. The system volume root and
//! `CommandCore` must already satisfy restrictive ACL rules; no attempt is made to repair system ACLs.
use crate::windows_helper_config::{check_acl, Readers};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetVolumePathNameW(file: *const u16, volume: *mut u16, size: u32) -> i32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetModuleFileNameW(module: *mut core::ffi::c_void, name: *mut u16, size: u32) -> u32;
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted product path")
}

// Only a DOS drive root is accepted, never a UNC path, volume mount, or alias.
fn drive_root(volume: &[u16]) -> io::Result<PathBuf> {
    if volume.len() != 3
        || !((u16::from(b'A')..=u16::from(b'Z')).contains(&volume[0])
            || (u16::from(b'a')..=u16::from(b'z')).contains(&volume[0]))
        || volume[1] != b':' as u16
        || volume[2] != b'\\' as u16
    {
        return Err(denied());
    }
    Ok(PathBuf::from(
        String::from_utf16(volume).map_err(|_| denied())?,
    ))
}

pub(crate) fn system_volume() -> io::Result<PathBuf> {
    let mut windows = [0u16; 32768];
    let n =
        unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    if n == 0 || n >= windows.len() {
        return Err(denied());
    }
    let mut volume = [0u16; 32768];
    if unsafe { GetVolumePathNameW(windows.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) }
        == 0
    {
        return Err(denied());
    }
    let end = volume.iter().position(|&c| c == 0).ok_or_else(denied)?;
    let root = drive_root(&volume[..end])?;
    // DRIVE_FIXED: reject removable, remote, RAM, and unknown media.
    if unsafe { GetDriveTypeW(volume.as_ptr()) } != 3 {
        return Err(denied());
    }
    Ok(root)
}

fn open_component(path: &Path, directory: bool, protected: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(if directory {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        } else {
            FILE_SHARE_READ
        })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.is_dir() != directory
        || (!directory && !metadata.is_file())
    {
        return Err(denied());
    }
    if !directory {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
        {
            return Err(denied());
        }
    }
    check_acl(
        &file,
        protected,
        if directory && !protected {
            Readers::VolumeRoot
        } else {
            Readers::NonPrivilegedReadExecute
        },
    )?;
    Ok(file)
}

/// Read-only preflight of the fixed system-volume root, before provisioning.
pub(crate) fn checked_product_directory() -> io::Result<PathBuf> {
    let volume = system_volume()?;
    let _root = open_component(&volume, true, false)?;
    Ok(volume.join("CommandCore").join("Helper"))
}

/// Pins the system-volume root, both product directories, and the fixed executable.
/// The caller cannot select any component. Failure is final; nothing is repaired.
pub struct ProtectedProductPath {
    root: File,
    parent: File,
    directory: File,
    executable: File,
    path: PathBuf,
}

impl ProtectedProductPath {
    pub fn open() -> io::Result<Self> {
        let root_path = system_volume()?;
        let parent_path = root_path.join("CommandCore");
        let path = parent_path.join("Helper");
        let exe_path = path.join("commandcore-windows-helper-service.exe");
        let root = open_component(&root_path, true, false)?;
        let parent = open_component(&parent_path, true, true)?;
        let directory = open_component(&path, true, true)?;
        let executable = open_component(&exe_path, false, false)?;
        let mut module = [0u16; 32768];
        let n = unsafe {
            GetModuleFileNameW(
                std::ptr::null_mut(),
                module.as_mut_ptr(),
                module.len() as u32,
            )
        } as usize;
        if n == 0 || n >= module.len() {
            return Err(denied());
        }
        let actual = String::from_utf16(&module[..n]).map_err(|_| denied())?;
        let expected = exe_path.to_str().ok_or_else(denied)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(denied());
        }
        Ok(Self {
            root,
            parent,
            directory,
            executable,
            path,
        })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.path
    }

    /// Recheck mutable ACLs and object attributes on the pinned objects.
    pub fn check(&self) -> io::Result<()> {
        for directory in [&self.root, &self.parent, &self.directory] {
            let metadata = directory.metadata()?;
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(denied());
            }
        }
        let metadata = self.executable.metadata()?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || unsafe { GetFileInformationByHandle(self.executable.as_raw_handle(), &mut info) }
                == 0
            || info.nNumberOfLinks != 1
        {
            return Err(denied());
        }
        check_acl(&self.root, false, Readers::VolumeRoot)?;
        check_acl(&self.parent, true, Readers::NonPrivilegedReadExecute)?;
        check_acl(&self.directory, true, Readers::NonPrivilegedReadExecute)?;
        check_acl(&self.executable, false, Readers::NonPrivilegedReadExecute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_drive_roots() {
        for value in [
            "",
            "C:",
            "C:\\mount\\",
            "\\\\server\\share\\",
            "1:\\",
            "C:/",
        ] {
            assert!(drive_root(&value.encode_utf16().collect::<Vec<_>>()).is_err());
        }
        assert!(drive_root(&"C:\\".encode_utf16().collect::<Vec<_>>()).is_ok());
    }
}
