//! Experimental service-side validation for the protected SCM test fixture.
//! Not a general Windows filesystem trust validator or a release installer.
//! The fixture is under Program Files; its parent must be administrator-controlled.
use crate::windows_helper_pipe::WindowsAccountSid;
use serde::Deserialize;
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io::{self, Read},
    mem::size_of,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr::{addr_of, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_SUCCESS},
    Security::{
        AclSizeInformation,
        Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT},
        EqualSid, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
        IsValidAcl, IsValidSid, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
    },
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
    System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted local helper fixture",
    )
}

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn privileged_sid(sid: PSID) -> bool {
    !sid.is_null()
        && unsafe {
            IsValidSid(sid) != 0
                && (IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
        }
}

enum Readers<'a> {
    NonPrivilegedReadExecute,
    PrivilegedOnly,
    SelectedAccount(&'a str),
}

fn check_acl(file: &File, protected: bool, readers: Readers<'_>) -> io::Result<()> {
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _descriptor = LocalMemory(descriptor);
    if descriptor.is_null()
        || !privileged_sid(owner)
        || acl.is_null()
        || unsafe { IsValidAcl(acl) } == 0
    {
        return Err(denied());
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
        || (protected && control & SE_DACL_PROTECTED == 0)
    {
        return Err(denied());
    }
    let selected = if let Readers::SelectedAccount(sid) = readers {
        let wide: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw = null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw) } == 0 {
            return Err(denied());
        }
        Some(LocalMemory(raw))
    } else {
        None
    };
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AceCount == 0
        || info.AceCount > 128
    {
        return Err(denied());
    }
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(denied());
        }
        // The Windows API validated the ACL and returned an aligned ACE pointer.
        // Only simple access-allowed ACEs are accepted, never conditional/object ACEs.
        let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() + 4
        {
            return Err(denied());
        }
        let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = addr_of!(allow.SidStart).cast_mut().cast::<c_void>();
        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        let sid_length = 8 + 4 * usize::from(unsafe { *sid.cast::<u8>().add(1) });
        if sid_offset + sid_length > usize::from(header.AceSize)
            || unsafe { IsValidSid(sid) } == 0
            || unsafe { GetLengthSid(sid) } as usize != sid_length
        {
            return Err(denied());
        }
        if privileged_sid(sid) {
            continue;
        }
        let permitted = match readers {
            Readers::NonPrivilegedReadExecute => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            Readers::SelectedAccount(_)
                if selected
                    .as_ref()
                    .is_some_and(|s| unsafe { EqualSid(sid, s.0) } != 0) =>
            {
                FILE_GENERIC_READ
            }
            _ => return Err(denied()),
        };
        if allow.Mask & !permitted != 0 {
            return Err(denied());
        }
    }
    Ok(())
}

fn open_checked(path: &Path, directory: bool, readers: Readers<'_>) -> io::Result<File> {
    open_checked_access(path, directory, readers, FILE_GENERIC_READ)
}

fn open_checked_access(
    path: &Path,
    directory: bool,
    readers: Readers<'_>,
    access: u32,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(if directory {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        } else {
            FILE_SHARE_READ
        })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.is_dir() != directory
        || (!directory && !meta.is_file())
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
    check_acl(&file, directory, readers)?;
    Ok(file)
}

fn read_bounded(
    root: &Path,
    name: &str,
    limit: usize,
    readers: Readers<'_>,
) -> io::Result<Vec<u8>> {
    let file = open_checked(&root.join(name), false, readers)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(denied());
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbePolicy {
    schema_version: u32,
    remote_probes_enabled: bool,
}

fn policy_enabled(bytes: &[u8]) -> bool {
    serde_json::from_slice::<ProbePolicy>(bytes)
        .is_ok_and(|policy| policy.schema_version == 1 && policy.remote_probes_enabled)
}

/// Holds the validated directory open without delete sharing for the service lifetime.
/// A pause, invalid policy, key change or ACL change denies further probes.
pub struct ProtectedProbeFixture {
    root: PathBuf,
    directory: File,
    owner_sid: String,
    secret: Vec<u8>,
}

impl ProtectedProbeFixture {
    pub fn open(root: &Path) -> io::Result<Self> {
        let directory = open_checked(root, true, Readers::NonPrivilegedReadExecute)?;
        let owner = read_bounded(root, "owner.sid", 256, Readers::PrivilegedOnly)?;
        let owner_sid = std::str::from_utf8(&owner)
            .map_err(|_| denied())?
            .trim()
            .to_owned();
        WindowsAccountSid::parse(&owner_sid)?;
        let secret = read_bounded(root, "helper.key", 48, Readers::SelectedAccount(&owner_sid))?;
        if secret.len() != 48 {
            return Err(denied());
        }
        let fixture = Self {
            root: root.to_path_buf(),
            directory,
            owner_sid,
            secret,
        };
        fixture.check()?;
        Ok(fixture)
    }

    /// Disposable startup acceptance only. The administrator provisions an
    /// independently signed fixed marker-read request and a fresh ledger.
    /// The fixed clock below is solely a CI vector clock, not live admission.
    /// Returns true only for the first authorized fixture invocation.
    pub fn verify_fixture_owner_admission(&self) -> io::Result<bool> {
        use crate::{
            helper_owner_job::{consume_verified_job, verify_consumed_job, verify_helper_job},
            policy::PermissionProfile,
        };
        self.check()?;
        let public: [u8; 32] = read_bounded(
            &self.root,
            "owner-job-public.bin",
            32,
            Readers::PrivilegedOnly,
        )?
        .try_into()
        .map_err(|_| denied())?;
        let request = read_bounded(
            &self.root,
            "owner-job-request.json",
            8192,
            Readers::PrivilegedOnly,
        )?;
        let request: serde_json::Value = serde_json::from_slice(&request).map_err(|_| denied())?;
        let job = verify_helper_job(
            &request,
            &public,
            "fixture-device",
            "fixture-controller",
            1020,
            PermissionProfile::FullControl,
        )
        .map_err(|_| denied())?;
        // This test cannot turn signed data into caller-selected operations.
        if job["tool"] != "fs.read"
            || job["arguments"] != serde_json::json!({"path":"job-fixture.txt"})
        {
            return Err(denied());
        }
        let mode = read_bounded(
            &self.root,
            "owner-job-mode.txt",
            16,
            Readers::PrivilegedOnly,
        )?;
        let mut ledger = open_checked_access(
            &self.root.join("owner-job-ledger.txt"),
            false,
            Readers::PrivilegedOnly,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        )?;
        match mode.as_slice() {
            b"fresh" => {
                consume_verified_job(&mut ledger, &job, || 1020).map_err(|_| denied())?;
                Ok(true)
            }
            b"replay" => {
                verify_consumed_job(&mut ledger, &job).map_err(|_| denied())?;
                Ok(false)
            }
            _ => Err(denied()),
        }
    }

    pub fn owner(&self) -> io::Result<WindowsAccountSid> {
        WindowsAccountSid::parse(&self.owner_sid)
    }
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }
    pub fn check(&self) -> io::Result<()> {
        check_acl(&self.directory, true, Readers::NonPrivilegedReadExecute)?;
        let owner = read_bounded(&self.root, "owner.sid", 256, Readers::PrivilegedOnly)?;
        if std::str::from_utf8(&owner).map_err(|_| denied())?.trim() != self.owner_sid {
            return Err(denied());
        }
        let policy = read_bounded(
            &self.root,
            "probe-policy.json",
            1024,
            Readers::PrivilegedOnly,
        )?;
        if !policy_enabled(&policy) {
            return Err(denied());
        }
        let secret = read_bounded(
            &self.root,
            "helper.key",
            48,
            Readers::SelectedAccount(&self.owner_sid),
        )?;
        if secret != self.secret {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_named_pipe_policy_requires_explicit_version_and_opt_in() {
        assert!(policy_enabled(
            br#"{"schema_version":1,"remote_probes_enabled":true}"#
        ));
        for bad in [
            &b"{}"[..],
            br#"{"schema_version":2,"remote_probes_enabled":true}"#,
            br#"{"schema_version":1,"remote_probes_enabled":false}"#,
            br#"{"schema_version":1,"remote_probes_enabled":"true"}"#,
            br#"{"schema_version":1,"remote_probes_enabled":true,"extra":true}"#,
            br#"{"schema_version":1,"remote_probes_enabled":false,"remote_probes_enabled":true}"#,
        ] {
            assert!(!policy_enabled(bad));
        }
    }
}
