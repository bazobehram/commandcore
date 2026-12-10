//! Separate opt-in local diagnostic SCM service. Not a release helper.
//! Never dispatches arbitrary commands, exposes elevated capabilities,
//! accepts a remote endpoint, creates accounts, or installs a service.
use crate::{
    windows_helper_config::ProtectedDiagnosticService,
    windows_helper_pipe::{
        create_next_probe_pipe, create_probe_pipe, current_process_is_local_system, peer_matches,
    },
    windows_helper_server::{read_frame, IO_TIMEOUT},
};
use std::{
    ffi::c_void,
    io,
    path::Path,
    ptr::{null, null_mut},
    sync::OnceLock,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, ERROR_SUCCESS},
    System::Services::*,
};

pub(crate) const SERVICE: &str = "CommandCoreWindowsHelperCandidate";
const PIPE: &str = r"\\.\pipe\CommandCoreWindowsHelperCandidateV1";
static STOP: OnceLock<CancellationToken> = OnceLock::new();

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "diagnostic service candidate denied",
    )
}

fn status(handle: SERVICE_STATUS_HANDLE, state: u32, exit: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 10000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &value) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP => {
            if let Some(stop) = STOP.get() {
                stop.cancel();
            }
            ERROR_SUCCESS
        }
        SERVICE_CONTROL_INTERROGATE => ERROR_SUCCESS,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    if argc != 1 || argv.is_null() || unsafe { (*argv).is_null() } {
        return;
    }
    let expected: Vec<u16> = SERVICE.encode_utf16().chain([0]).collect();
    // SCM guarantees a NUL-terminated service-name string. Read only the
    // expected length, stopping at the first differing character.
    let name = unsafe { *argv };
    for (i, word) in expected.iter().enumerate() {
        if unsafe { *name.add(i) } != *word {
            return;
        }
    }
    let stop = CancellationToken::new();
    if STOP.set(stop.clone()).is_err() {
        return;
    }
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name, Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = serve(handle, stop);
    let _ = status(handle, SERVICE_STOP_PENDING, 0);
    let _ = status(
        handle,
        SERVICE_STOPPED,
        if result.is_ok() { 0 } else { ERROR_GEN_FAILURE },
    );
}

fn configure_candidate_process(
    owner: &crate::windows_helper_pipe::WindowsAccountSid,
) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
        },
        System::Threading::{
            GetCurrentProcess, PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        },
    };
    if !current_process_is_local_system()? {
        return Err(denied());
    }
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let sddl: Vec<u16> = format!(
        "D:P(A;;0x{PROCESS_ALL_ACCESS:08X};;;SY)(A;;0x{PROCESS_ALL_ACCESS:08X};;;BA)(A;;0x{access:08X};;;{})",
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut descriptor = null_mut();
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
    // Only the current candidate process object, not its token, service
    // registration, executable or any other process. Never a NULL DACL.
    let result = unsafe {
        SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor)
    };
    let error = io::Error::last_os_error();
    unsafe { LocalFree(descriptor) };
    if result == 0 {
        return Err(error);
    }
    Ok(())
}

fn serve(handle: SERVICE_STATUS_HANDLE, stop: CancellationToken) -> io::Result<()> {
    status(handle, SERVICE_START_PENDING, 0)?;
    if !current_process_is_local_system()? {
        return Err(denied());
    }
    let mut config = ProtectedDiagnosticService::open()?;
    let owner = config.owner()?;
    configure_candidate_process(&owner)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let path = Path::new(PIPE);
        let mut pipe = create_probe_pipe(path, &owner)?;
        status(handle, SERVICE_RUNNING, 0)?;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                result = pipe.connect() => result?,
            }
            let one = async {
                let frame = read_frame(&mut pipe).await?;
                if !peer_matches(&pipe, &owner)? {
                    return Err(denied());
                }
                let reply = config.reply(&frame)?;
                pipe.write_all(&reply).await?;
                pipe.flush().await?;
                let mut unused = [0u8; 1];
                let _ = pipe.read(&mut unused).await;
                Ok::<(), io::Error>(())
            };
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                _ = timeout(IO_TIMEOUT, one) => {}
            }
            pipe = create_next_probe_pipe(path, &owner)?;
        }
    })
}

unsafe extern "system" fn privileged_service_main(argc: u32, argv: *mut *mut u16) {
    if argc != 1 || argv.is_null() || unsafe { (*argv).is_null() } {
        return;
    }
    let expected: Vec<u16> = crate::windows_privileged_helper::PRIVILEGED_SERVICE_NAME
        .encode_utf16()
        .chain([0])
        .collect();
    let name = unsafe { *argv };
    for (i, word) in expected.iter().enumerate() {
        if unsafe { *name.add(i) } != *word {
            return;
        }
    }
    let stop = CancellationToken::new();
    if STOP.set(stop.clone()).is_err() {
        return;
    }
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name, Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = crate::windows_privileged_helper::service::serve(handle, stop);
    let _ = status(handle, SERVICE_STOP_PENDING, 0);
    let _ = status(
        handle,
        SERVICE_STOPPED,
        if result.is_ok() { 0 } else { ERROR_GEN_FAILURE },
    );
}

pub fn run() -> io::Result<()> {
    if std::env::args_os().len() != 1 || !current_process_is_local_system()? {
        return Err(denied());
    }
    let mut candidate_name: Vec<u16> = SERVICE.encode_utf16().chain([0]).collect();
    let mut privileged_name: Vec<u16> = crate::windows_privileged_helper::PRIVILEGED_SERVICE_NAME
        .encode_utf16()
        .chain([0])
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: privileged_name.as_mut_ptr(),
            lpServiceProc: Some(privileged_service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: candidate_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Unified `commandcore-agent.exe windows-privileged-helper` LocalSystem SCM entrypoint.
pub fn run_privileged_helper() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2
        || args[1] != "windows-privileged-helper"
        || !current_process_is_local_system()?
    {
        return Err(denied());
    }
    let mut privileged_name: Vec<u16> = crate::windows_privileged_helper::PRIVILEGED_SERVICE_NAME
        .encode_utf16()
        .chain([0])
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: privileged_name.as_mut_ptr(),
            lpServiceProc: Some(privileged_service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read-only test preflight; never creates directories or changes ACLs.
pub fn candidate_test_directory() -> io::Result<std::path::PathBuf> {
    crate::windows_helper_product_path::checked_product_directory()
}

/// Candidate-only diagnostic probe with fixed SCM and pipe identity.
pub async fn candidate_probe() -> anyhow::Result<serde_json::Value> {
    let root = crate::windows_helper_product_path::system_volume()?
        .join("CommandCore")
        .join("Helper");
    let client = crate::helper::HelperClient {
        socket_path: PIPE.into(),
        secret_path: root.join("helper.key"),
    };
    let mut pinned = None;
    client
        .experimental_probe_with_peer_check(|pipe| {
            crate::windows_helper_scm::verify_candidate_server(pipe, &mut pinned)
        })
        .await
}
