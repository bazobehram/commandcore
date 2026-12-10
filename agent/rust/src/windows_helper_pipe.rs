//! Experimental local Windows pipe ACL and kernel peer checks.
//!
//! This module does not authorize elevated execution or authenticate the server
//! executable. The signed default Agent never enables this feature.
use crate::helper::validate_windows_pipe;
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
            SDDL_REVISION_1,
        },
        EqualSid, GetTokenInformation, IsValidSid, RevertToSelf, SecurityIdentification,
        TokenImpersonationLevel, TokenUser, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
        OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

// Do not use GENERIC_WRITE: its FILE_APPEND_DATA bit is also the right to
// create additional server instances of a named pipe.
const CLIENT_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) {
        // Windows allocated these objects using LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

#[derive(Clone, Debug)]
pub struct WindowsAccountSid(String);

impl WindowsAccountSid {
    pub fn parse(value: &str) -> io::Result<Self> {
        // Accept only canonical local/domain or cloud account SID shapes,
        // not SDDL aliases, broad well-known groups, or arbitrary SDDL.
        let suffix = value
            .strip_prefix("S-1-5-21-")
            .or_else(|| value.strip_prefix("S-1-12-1-"))
            .ok_or_else(|| invalid("explicit Windows account SID required"))?;
        let components: Vec<_> = suffix.split('-').collect();
        if components.len() != 4
            || components.iter().any(|part| {
                part.parse::<u32>()
                    .ok()
                    .is_none_or(|number| number.to_string() != *part)
            })
        {
            return Err(invalid("invalid account SID"));
        }
        let account = Self(value.to_owned());
        account.binary()?;
        Ok(account)
    }

    /// Canonical, validated SID text for the disposable SCM fixture.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn binary(&self) -> io::Result<LocalMemory> {
        let mut sid = null_mut();
        // SAFETY: the input is NUL-terminated and the API returns an owned SID.
        if unsafe { ConvertStringSidToSidW(wide(&self.0).as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let allocation = LocalMemory(sid);
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(invalid("invalid account SID"));
        }
        Ok(allocation)
    }

    fn pipe_dacl(&self) -> String {
        format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{CLIENT_ACCESS:08X};;;{})",
            self.0
        )
    }
}

fn local_path(path: &Path) -> io::Result<()> {
    validate_windows_pipe(path).map_err(|_| invalid("unrecognized local helper pipe"))
}

/// Open the first, local-only pipe instance with an explicit protected DACL.
/// The SID must come from independently trusted local owner configuration.
pub fn create_probe_pipe(path: &Path, owner: &WindowsAccountSid) -> io::Result<NamedPipeServer> {
    create_pipe_instance(path, owner, true, 2)
}

/// The current instance must remain alive until the replacement is created.
pub(crate) fn create_next_probe_pipe(
    path: &Path,
    owner: &WindowsAccountSid,
) -> io::Result<NamedPipeServer> {
    create_pipe_instance(path, owner, false, 2)
}

/// Privileged helper named pipe with headroom for concurrent probes and jobs.
#[cfg(feature = "windows-helper-service-candidate")]
pub(crate) fn create_privileged_pipe(
    path: &Path,
    owner: &WindowsAccountSid,
    first: bool,
) -> io::Result<NamedPipeServer> {
    create_pipe_instance(path, owner, first, 32)
}

fn create_pipe_instance(
    path: &Path,
    owner: &WindowsAccountSid,
    first: bool,
    max_instances: usize,
) -> io::Result<NamedPipeServer> {
    local_path(path)?;
    let mut descriptor = null_mut();
    let sddl = wide(&owner.pipe_dacl());
    // SAFETY: pointers are valid for the call; LocalMemory owns the result.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalMemory(descriptor);
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: the descriptor and attributes live through pipe creation.
    // No handle inheritance; the kernel copies the security descriptor.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(max_instances)
            .create_with_security_attributes_raw(
                path,
                (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

/// Use only the specific data/attribute rights granted by the server DACL.
/// Identification-only SQOS prevents the server acting as the client.
/// This does not prove the identity of the server executable.
pub fn connect_probe_pipe(path: &Path) -> io::Result<NamedPipeClient> {
    local_path(path)?;
    let name: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Retry briefly on ERROR_PIPE_BUSY (231) during server pipe-instance handoff.
    let mut attempts = 0u32;
    loop {
        // SAFETY: validated NUL-terminated local pipe, non-inheritable handle,
        // overlapped mode required by Tokio.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: transfer ownership of the newly opened overlapped handle.
            return unsafe { NamedPipeClient::from_raw_handle(handle) };
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(231) && attempts < 10 {
            attempts += 1;
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        return Err(err);
    }
}

fn thread_token() -> io::Result<OwnedHandle> {
    let mut handle = null_mut();
    // SAFETY: token handle is returned exclusively to this function.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn with_user_sid<T>(
    token: &OwnedHandle,
    read: impl FnOnce(PSID) -> io::Result<T>,
) -> io::Result<T> {
    let mut needed = 0u32;
    // SAFETY: first call obtains required buffer length only.
    let result = unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut needed)
    };
    if result != 0
        || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || (needed as usize) < size_of::<TOKEN_USER>()
        || needed > 65_536
    {
        return Err(denied("cannot query Windows token user"));
    }
    // Allocate word-aligned storage for TOKEN_USER and its SID.
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let mut actual = 0u32;
    // SAFETY: the allocated buffer has at least needed bytes and appropriate alignment.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut actual,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if actual > needed || (actual as usize) < size_of::<TOKEN_USER>() {
        return Err(denied("invalid token user length"));
    }
    // SAFETY: the kernel initialized TOKEN_USER in this aligned buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(denied("invalid token user SID"));
    }
    read(sid)
}

struct RevertGuard;
impl Drop for RevertGuard {
    fn drop(&mut self) {
        // Never resume a service thread with an unexpected impersonation token.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Check the kernel token for the last message actually read from this pipe.
/// Call synchronously immediately after reading a complete request. No await,
/// callback into the executor, or privileged operation while impersonating.
pub fn peer_matches(pipe: &NamedPipeServer, owner: &WindowsAccountSid) -> io::Result<bool> {
    let expected = owner.binary()?;
    match thread_token() {
        Err(e) if e.raw_os_error() == Some(ERROR_NO_TOKEN as i32) => (),
        _ => {
            return Err(denied(
                "thread already impersonating or token state unknown",
            ))
        }
    }
    // SAFETY: the server handle is valid and belongs to this connection.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _revert = RevertGuard;
    let token = thread_token()?;
    let mut level = 0i32;
    let mut actual = 0u32;
    // SAFETY: level is a properly sized SECURITY_IMPERSONATION_LEVEL buffer.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenImpersonationLevel,
            (&mut level as *mut i32).cast(),
            size_of::<i32>() as u32,
            &mut actual,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if actual != size_of::<i32>() as u32 || level < SecurityIdentification {
        return Err(denied("unidentifiable Windows pipe peer"));
    }
    with_user_sid(&token, |sid| Ok(unsafe { EqualSid(sid, expected.0) } != 0))
}

/// Check the actual process token, not an environment-provided account name.
pub fn current_process_is_local_system() -> io::Result<bool> {
    use windows_sys::Win32::{
        Security::{IsWellKnownSid, WinLocalSystemSid},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut handle = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    with_user_sid(&token, |sid| {
        Ok(unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0)
    })
}

/// Test the current native process token against an explicit account SID.
/// No privilege or policy changes are performed.
pub fn current_process_matches_account(expected: &str) -> io::Result<bool> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let expected = WindowsAccountSid::parse(expected)?.binary()?;
    let mut handle = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    with_user_sid(&token, |sid| Ok(unsafe { EqualSid(sid, expected.0) } != 0))
}

#[cfg(test)]
pub(crate) fn current_test_account() -> io::Result<WindowsAccountSid> {
    use windows_sys::Win32::{
        Security::Authorization::ConvertSidToStringSidW,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut handle = null_mut();
    // SAFETY: current process token, returned handle owned by this function.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    with_user_sid(&token, |sid| {
        let mut text = null_mut();
        // SAFETY: SID belongs to the live token information buffer.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _allocation = LocalMemory(text.cast());
        // The Windows SID API returns a NUL-terminated string.
        let mut len = 0;
        while len < 184 && unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        if len == 184 {
            return Err(invalid("SID too long"));
        }
        let value = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) })
            .map_err(|_| invalid("invalid SID text"))?;
        WindowsAccountSid::parse(&value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;

    #[test]
    fn windows_named_pipe_owner_acl_is_explicit_and_has_no_client_instance_right() {
        for bad in [
            "WD",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-01-2-3-4",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4)(A;;GA;;;WD",
        ] {
            assert!(WindowsAccountSid::parse(bad).is_err());
        }
        let owner = WindowsAccountSid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(
            owner.pipe_dacl(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100083;;;S-1-5-21-1-2-3-1001)"
        );
    }

    #[tokio::test]
    async fn windows_named_pipe_kernel_peer_and_first_instance_are_verified() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::{timeout, Duration};
        let owner = current_test_account().unwrap();
        let pipe = format!(
            r"\\.\pipe\CommandCoreTest_{}",
            uuid::Uuid::new_v4().simple()
        );
        let path = Path::new(&pipe);
        let mut server = create_probe_pipe(path, &owner).unwrap();
        assert!(create_probe_pipe(path, &owner).is_err());
        let mut client = connect_probe_pipe(path).unwrap();
        let scenario = async {
            server.connect().await.unwrap();
            client.write_all(b"probe").await.unwrap();
            let mut bytes = [0u8; 5];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"probe");
            assert!(peer_matches(&server, &owner).unwrap());
            let foreign = WindowsAccountSid::parse("S-1-5-21-1-2-3-1001").unwrap();
            assert_ne!(foreign.0, owner.0);
            assert!(!peer_matches(&server, &foreign).unwrap());
            // No impersonation token may remain after either result.
            assert_eq!(
                thread_token().unwrap_err().raw_os_error(),
                Some(ERROR_NO_TOKEN as i32)
            );
            server.write_all(b"ok").await.unwrap();
            let mut response = [0u8; 2];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"ok");
        };
        timeout(Duration::from_secs(10), scenario).await.unwrap();
    }
}
