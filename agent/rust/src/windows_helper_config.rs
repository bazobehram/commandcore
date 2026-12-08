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

#[cfg(feature = "windows-helper-service-candidate")]
fn trusted_installer_sid(sid: PSID) -> bool {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return false;
    }
    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    let wide: Vec<u16> = TRUSTED_INSTALLER
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut expected = null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut expected) } == 0 || expected.is_null() {
        return false;
    }
    let _guard = LocalMemory(expected);
    unsafe { EqualSid(sid, expected) != 0 }
}

fn volume_root_owner_allowed(owner: PSID, readers: &Readers<'_>) -> bool {
    #[cfg(feature = "windows-helper-service-candidate")]
    if matches!(readers, Readers::VolumeRoot) && trusted_installer_sid(owner) {
        return true;
    }
    let _ = (owner, readers);
    false
}

pub(crate) enum Readers<'a> {
    NonPrivilegedReadExecute,
    #[cfg(feature = "windows-helper-service-candidate")]
    VolumeRoot,
    PrivilegedOnly,
    SelectedAccount(&'a str),
}

// Only for the system volume root: creation of a different subdirectory
// is not permission to replace an existing, protected child. Inherit-only
// ACEs do not apply to this object; the product child DACLs are protected.
#[cfg(feature = "windows-helper-service-candidate")]
fn root_ace_allowed(flags: u8, mask: u32) -> bool {
    const INHERIT_ONLY: u8 = 0x08;
    const INHERIT_TARGETS: u8 = 0x03;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
    if flags & !0x1f != 0 {
        return false;
    }
    if flags & INHERIT_ONLY != 0 {
        return flags & INHERIT_TARGETS != 0;
    }
    mask & !(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_ADD_SUBDIRECTORY) == 0
}

pub(crate) fn check_acl(file: &File, protected: bool, readers: Readers<'_>) -> io::Result<()> {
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
        || (!privileged_sid(owner) && !volume_root_owner_allowed(owner, &readers))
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
        #[cfg(feature = "windows-helper-service-candidate")]
        if matches!(readers, Readers::VolumeRoot) {
            if header.AceFlags & !0x1f == 0
                && (privileged_sid(sid) || root_ace_allowed(header.AceFlags, allow.Mask))
            {
                continue;
            }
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

// Administrator-provisioned, independent admission identity. This experimental
// boundary does not authenticate an OS peer or dispatch the admitted job.
#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct AdmissionSettings {
    schema_version: u32,
    enabled: bool,
    device_id: String,
    audience: String,
}

fn admission_settings(bytes: &[u8]) -> io::Result<AdmissionSettings> {
    let value: AdmissionSettings = serde_json::from_slice(bytes).map_err(|_| denied())?;
    if value.schema_version != 1
        || !value.enabled
        || value.device_id.is_empty()
        || value.audience.is_empty()
        || value.device_id.len() > 128
        || value.audience.len() > 128
        || !value
            .device_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || !value
            .audience
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(denied());
    }
    Ok(value)
}

struct ProtectedAdmission {
    root: PathBuf,
    directory: File,
    ledger: File,
    owner_key: [u8; 32],
    settings: AdmissionSettings,
    gate: crate::windows_helper_auth::WindowsProbeGate,
}

impl ProtectedAdmission {
    fn open(root: &Path) -> io::Result<Self> {
        let directory = open_checked(root, true, Readers::NonPrivilegedReadExecute)?;
        let owner_key = read_bounded(root, "owner-job-public.bin", 32, Readers::PrivilegedOnly)?
            .try_into()
            .map_err(|_| denied())?;
        let settings = admission_settings(&read_bounded(
            root,
            "owner-job-admission.json",
            1024,
            Readers::PrivilegedOnly,
        )?)?;
        // Existing file only; no delete or write sharing, creation, or repair.
        let ledger = open_checked_access(
            &root.join("owner-job-ledger.txt"),
            false,
            Readers::PrivilegedOnly,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        )?;
        let this = Self {
            root: root.to_path_buf(),
            directory,
            ledger,
            owner_key,
            settings,
            gate: crate::windows_helper_auth::WindowsProbeGate::default(),
        };
        this.check()?;
        Ok(this)
    }

    fn check(&self) -> io::Result<()> {
        check_acl(&self.directory, true, Readers::NonPrivilegedReadExecute)?;
        check_acl(&self.ledger, false, Readers::PrivilegedOnly)?;
        // The pinned directory and ledger deny delete sharing. Recheck the
        // ledger's attributes and link count on the same writable handle.
        let metadata = self.ledger.metadata()?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || unsafe { GetFileInformationByHandle(self.ledger.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
        {
            return Err(denied());
        }
        if read_bounded(
            &self.root,
            "owner-job-public.bin",
            32,
            Readers::PrivilegedOnly,
        )? != self.owner_key
            || admission_settings(&read_bounded(
                &self.root,
                "owner-job-admission.json",
                1024,
                Readers::PrivilegedOnly,
            )?)? != self.settings
        {
            return Err(denied());
        }
        Ok(())
    }

    /// Caller must independently authenticate the local peer and transport secret,
    /// enforce its own policy, serialize calls and supply a trusted clock.
    fn admit(
        &mut self,
        frame: &[u8],
        secret: &[u8],
        clock: impl FnMut() -> i64,
    ) -> io::Result<crate::helper_owner_job::VerifiedHelperJob> {
        self.check()?;
        let trust = crate::windows_helper_auth::ExecuteAdmissionTrust {
            transport_secret: secret,
            owner_key: &self.owner_key,
            device_id: &self.settings.device_id,
            audience: &self.settings.audience,
            maximum_profile: crate::policy::PermissionProfile::FullControl,
        };
        self.gate
            .admit_execute(frame, &trust, &mut self.ledger, clock)
            .map_err(|_| denied())
    }
}

/// Holds the validated directory open without delete sharing for the service lifetime.
/// A pause, invalid policy, key change or ACL change denies further probes.
pub struct ProtectedProbeFixture {
    root: PathBuf,
    directory: File,
    owner_sid: String,
    secret: Vec<u8>,
    admission: ProtectedAdmission,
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
        let admission = ProtectedAdmission::open(root)?;
        let fixture = Self {
            root: root.to_path_buf(),
            directory,
            owner_sid,
            secret,
            admission,
        };
        fixture.check()?;
        Ok(fixture)
    }

    /// Disposable startup acceptance only. The administrator provisions an
    /// independently signed fixed marker-read request and a fresh ledger.
    /// The fixed clock below is solely a CI vector clock, not live admission.
    /// Returns true only for the first authorized fixture invocation.
    pub fn verify_fixture_owner_admission(&mut self) -> io::Result<bool> {
        use crate::{
            helper_owner_job::{verify_consumed_job, verify_helper_job},
            policy::PermissionProfile,
        };
        self.check()?;
        let request = read_bounded(
            &self.root,
            "owner-job-request.json",
            8192,
            Readers::PrivilegedOnly,
        )?;
        let request = crate::owner_job::parse_strict(&request).map_err(|_| denied())?;
        let job = verify_helper_job(
            &request,
            &self.admission.owner_key,
            &self.admission.settings.device_id,
            &self.admission.settings.audience,
            1020,
            PermissionProfile::FullControl,
        )
        .map_err(|_| denied())?;
        // This test cannot turn signed data into caller-selected operations.
        if job.tool() != "fs.read"
            || job.arguments() != &serde_json::json!({"path":"job-fixture.txt"})
        {
            return Err(denied());
        }
        let mode = read_bounded(
            &self.root,
            "owner-job-mode.txt",
            16,
            Readers::PrivilegedOnly,
        )?;
        match mode.as_slice() {
            b"fresh" => {
                // Only this disposable startup vector synthesizes a transport frame.
                // It does not represent an authenticated pipe client.
                use crate::helper::{canonical_bytes, normalized_helper_secret};
                use hmac::{Hmac, Mac};
                use sha2::Sha256;
                let mut frame = request;
                frame["request_id"] = serde_json::json!("00000000-0000-4000-8000-000000000001");
                frame["timestamp"] = serde_json::json!(1020);
                frame["nonce"] = serde_json::json!("0123456789abcdef0123456789abcdef");
                let mut mac =
                    Hmac::<Sha256>::new_from_slice(normalized_helper_secret(&self.secret))
                        .map_err(|_| denied())?;
                mac.update(&canonical_bytes(&frame).map_err(|_| denied())?);
                frame["mac"] = serde_json::json!(hex::encode(mac.finalize().into_bytes()));
                self.admission.admit(
                    &serde_json::to_vec(&frame).map_err(|_| denied())?,
                    &self.secret,
                    || 1020,
                )?;
                Ok(true)
            }
            b"replay" => {
                self.admission.check()?;
                verify_consumed_job(&mut self.admission.ledger, &job).map_err(|_| denied())?;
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
        self.admission.check()?;
        Ok(())
    }
}

/// Independently provisioned service-candidate state. No fixture request,
/// fixed clock, replay-mode selector, or child-launch path is accessible here.
#[cfg(feature = "windows-helper-service-candidate")]
pub(crate) struct ProtectedDiagnosticService {
    path: crate::windows_helper_product_path::ProtectedProductPath,
    owner_sid: String,
    secret: Vec<u8>,
    admission: ProtectedAdmission,
}

#[cfg(feature = "windows-helper-service-candidate")]
impl ProtectedDiagnosticService {
    pub(crate) fn open() -> io::Result<Self> {
        let path = crate::windows_helper_product_path::ProtectedProductPath::open()?;
        let root = path.directory();
        let owner = read_bounded(root, "owner.sid", 256, Readers::PrivilegedOnly)?;
        let owner_sid = std::str::from_utf8(&owner)
            .map_err(|_| denied())?
            .trim()
            .to_owned();
        WindowsAccountSid::parse(&owner_sid)?;
        let secret = read_bounded(root, "helper.key", 48, Readers::SelectedAccount(&owner_sid))?;
        if secret.len() != 48 || crate::helper::normalized_helper_secret(&secret).len() < 32 {
            return Err(denied());
        }
        let admission = ProtectedAdmission::open(root)?;
        let this = Self {
            path,
            owner_sid,
            secret,
            admission,
        };
        this.check()?;
        Ok(this)
    }

    pub(crate) fn owner(&self) -> io::Result<WindowsAccountSid> {
        WindowsAccountSid::parse(&self.owner_sid)
    }

    fn check(&self) -> io::Result<()> {
        self.path.check()?;
        let root = self.path.directory();
        let owner = read_bounded(root, "owner.sid", 256, Readers::PrivilegedOnly)?;
        if std::str::from_utf8(&owner).map_err(|_| denied())?.trim() != self.owner_sid {
            return Err(denied());
        }
        if !policy_enabled(&read_bounded(
            root,
            "probe-policy.json",
            1024,
            Readers::PrivilegedOnly,
        )?) {
            return Err(denied());
        }
        if read_bounded(
            root,
            "helper.key",
            48,
            Readers::SelectedAccount(&self.owner_sid),
        )? != self.secret
        {
            return Err(denied());
        }
        self.admission.check()
    }

    /// The caller must check the kernel peer before invoking this method.
    /// All callers share the gate inside the pinned admission state.
    pub(crate) fn reply(&mut self, frame: &[u8]) -> io::Result<Vec<u8>> {
        use crate::windows_helper_auth::{
            sign_diagnostic_reply, sign_probe_reply, ExecuteAdmissionTrust,
        };
        fn clock() -> i64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(-1)
        }
        self.check()?;
        let request = crate::owner_job::parse_strict(frame).map_err(|_| denied())?;
        match request["action"].as_str() {
            Some("probe") => {
                let now = u64::try_from(clock()).map_err(|_| denied())?;
                self.admission
                    .gate
                    .authenticate_probe(frame, &self.secret, now)
                    .map_err(|_| denied())?;
                self.check()?;
                sign_probe_reply(frame, &self.secret).map_err(|_| denied())
            }
            Some("execute") => {
                let trust = ExecuteAdmissionTrust {
                    transport_secret: &self.secret,
                    owner_key: &self.admission.owner_key,
                    device_id: &self.admission.settings.device_id,
                    audience: &self.admission.settings.audience,
                    maximum_profile: crate::policy::PermissionProfile::FullControl,
                };
                let job = self
                    .admission
                    .gate
                    .admit_diagnostic(frame, &trust, &mut self.admission.ledger, clock)
                    .map_err(|_| denied())?;
                // No dispatch, path access, shell or process launch. Only the
                // fixed, already authenticated service-state diagnostic.
                if job.tool() != "system.info" || job.arguments() != &serde_json::json!({}) {
                    return Err(denied());
                }
                self.check()?;
                sign_diagnostic_reply(frame, &self.secret).map_err(|_| denied())
            }
            _ => Err(denied()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "windows-helper-service-candidate")]
    #[test]
    fn volume_root_ace_mask_and_flags() {
        let read = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        assert!(root_ace_allowed(0, read | 0x0004));
        assert!(root_ace_allowed(0x0b, 0x10000000));
        assert!(!root_ace_allowed(0x08, read));
        assert!(!root_ace_allowed(0x80, read));
        // Write data, write EA, delete child, write attributes, delete,
        // write DACL/owner and generic write/all must not be effective.
        for forbidden in [
            0x0002, 0x0010, 0x0040, 0x0100, 0x00010000, 0x00040000, 0x00080000, 0x40000000,
            0x10000000,
        ] {
            assert!(!root_ace_allowed(0, read | forbidden));
        }
    }

    #[test]
    fn admission_settings_require_explicit_exact_identity_and_opt_in() {
        assert!(admission_settings(br#"{"schema_version":1,"enabled":true,"device_id":"fixture-device","audience":"fixture-controller"}"#).is_ok());
        for bad in [
            &b"{}"[..],
            br#"{"schema_version":1,"enabled":false,"device_id":"d","audience":"a"}"#,
            br#"{"schema_version":1,"enabled":true,"device_id":"","audience":"a"}"#,
            br#"{"schema_version":1,"enabled":true,"device_id":"d","audience":"a","extra":1}"#,
            br#"{"schema_version":1,"enabled":true,"enabled":true,"device_id":"d","audience":"a"}"#,
        ] {
            assert!(admission_settings(bad).is_err());
        }
    }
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
