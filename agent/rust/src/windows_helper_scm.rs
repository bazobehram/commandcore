//! Read-only SCM identity binding for the experimental Windows probe fixture.
//! This is not a production service attestation or execution authorization.
use std::{
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null,
};
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, WAIT_TIMEOUT},
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
            QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
            SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS, SERVICE_WIN32_OWN_PROCESS,
        },
        Threading::{
            GetProcessId, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
    },
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unexpected helper service identity",
    )
}

struct ScHandle(SC_HANDLE);
impl ScHandle {
    fn checked(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}
impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn running_pid(service: &ScHandle) -> io::Result<u32> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || status.dwCurrentState != SERVICE_RUNNING
        || status.dwProcessId == 0
    {
        return Err(denied());
    }
    Ok(status.dwProcessId)
}

// QueryServiceConfigW returns pointers into the caller's buffer. Bound every
// string by that buffer, checking alignment before reading UTF-16.
fn config_string(buffer: &[usize], pointer: *const u16) -> io::Result<&[u16]> {
    let base = buffer.as_ptr() as usize;
    let end = base
        .checked_add(std::mem::size_of_val(buffer))
        .ok_or_else(denied)?;
    let start = pointer as usize;
    if start < base || start >= end || !start.is_multiple_of(size_of::<u16>()) {
        return Err(denied());
    }
    let words = unsafe { std::slice::from_raw_parts(pointer, (end - start) / size_of::<u16>()) };
    let length = words
        .iter()
        .position(|word| *word == 0)
        .ok_or_else(denied)?;
    Ok(&words[..length])
}

fn verify_config(service: &ScHandle, expected_binary: &Path) -> io::Result<()> {
    let mut needed = 0u32;
    let result = unsafe { QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &mut needed) };
    if result != 0
        || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || (needed as usize) < size_of::<QUERY_SERVICE_CONFIGW>()
        || needed > 65_536
    {
        return Err(denied());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let mut actual = 0u32;
    let ptr = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if unsafe { QueryServiceConfigW(service.0, ptr, needed, &mut actual) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // The API initialized the structure in a suitably aligned buffer.
    let config = unsafe { &*ptr };
    let mut expected: Vec<u16> = vec![b'"' as u16];
    expected.extend(expected_binary.as_os_str().encode_wide());
    expected.push(b'"' as u16);
    let account = String::from_utf16(config_string(&buffer, config.lpServiceStartName)?)
        .map_err(|_| denied())?;
    if config.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || config_string(&buffer, config.lpBinaryPathName)? != expected.as_slice()
        || !(account.eq_ignore_ascii_case("LocalSystem")
            || account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM"))
    {
        return Err(denied());
    }
    Ok(())
}

// Keep the process object alive across both pipe checks. A PID alone is not
// a stable identity after a process exits and Windows reuses its ID.
pub struct FixtureServerProcess {
    pid: u32,
    handle: OwnedHandle,
}

impl FixtureServerProcess {
    fn open(pid: u32) -> io::Result<Self> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture_process_open",
            ));
        }
        Ok(Self {
            pid,
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
        })
    }

    fn verify_image(&self, pid: u32, expected: &Path) -> io::Result<()> {
        let handle = self.handle.as_raw_handle();
        if self.pid != pid
            || unsafe { GetProcessId(handle) } != pid
            || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture_image_or_liveness",
            ));
        }
        // Bounded Win32 path query; no process-memory, token modification,
        // termination or handle duplication rights are requested.
        let mut image = vec![0u16; 32768];
        let mut size = image.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, image.as_mut_ptr(), &mut size)
        } == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture_image_query",
            ));
        }
        if size == 0 || size as usize >= image.len() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture_image_or_liveness",
            ));
        }
        let wanted: Vec<u16> = expected.as_os_str().encode_wide().collect();
        if image[..size as usize] != wanted
            || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture_image_or_liveness",
            ));
        }
        Ok(())
    }
}

/// Bind a connected local pipe to the independently expected disposable SCM
/// registration, including its configured account, image path and current PID.
/// Never opens a process for modification, starts a service or changes ACLs.
pub fn verify_fixture_server(
    client: &NamedPipeClient,
    service_name: &str,
    expected_binary: &Path,
    pinned: &mut Option<FixtureServerProcess>,
) -> io::Result<()> {
    let suffix = service_name
        .strip_prefix("CommandCoreProbeFixture-")
        .ok_or_else(denied)?;
    if suffix.len() != 32
        || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        || !expected_binary.is_absolute()
        || expected_binary.file_name().and_then(|n| n.to_str())
            != Some("windows_helper_probe_service.exe")
        || expected_binary
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            != Some(service_name)
    {
        return Err(denied());
    }
    verify_server(client, service_name, expected_binary, pinned)
}

/// Candidate-only identity check for the fixed product SCM registration.
/// Read-only path/process binding, not independent loaded-byte attestation.
#[cfg(feature = "windows-helper-service-candidate")]
pub(crate) fn verify_candidate_server(
    client: &NamedPipeClient,
    pinned: &mut Option<FixtureServerProcess>,
) -> io::Result<()> {
    let expected_binary = crate::windows_helper_product_path::system_volume()?
        .join("CommandCore")
        .join("Helper")
        .join("commandcore-windows-helper-service.exe");
    verify_server(
        client,
        crate::windows_helper_service::SERVICE,
        &expected_binary,
        pinned,
    )
}

fn verify_server(
    client: &NamedPipeClient,
    service_name: &str,
    expected_binary: &Path,
    pinned: &mut Option<FixtureServerProcess>,
) -> io::Result<()> {
    let name: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let manager = ScHandle::checked(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    let service = ScHandle::checked(unsafe {
        OpenServiceW(
            manager.0,
            name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    })?;
    verify_config(&service, expected_binary)?;
    let expected = running_pid(&service)?;
    let mut observed = 0u32;
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut observed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if observed != expected {
        return Err(denied());
    }
    if pinned.is_none() {
        *pinned = Some(FixtureServerProcess::open(expected)?);
    }
    pinned
        .as_ref()
        .ok_or_else(denied)?
        .verify_image(expected, expected_binary)?;
    let mut final_pid = 0;
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut final_pid) } == 0
        || final_pid != expected
        || running_pid(&service)? != expected
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_named_pipe_loaded_image_identity() {
        let pid = std::process::id();
        let image = std::env::current_exe().unwrap();
        let process = FixtureServerProcess::open(pid).unwrap();
        assert!(process.verify_image(pid, &image).is_ok());
        assert!(process
            .verify_image(pid, &image.with_extension("wrong"))
            .is_err());
        assert!(process.verify_image(0, &image).is_err());
    }
}
