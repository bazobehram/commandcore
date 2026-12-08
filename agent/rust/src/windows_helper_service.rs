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

const SERVICE: &str = "CommandCoreWindowsHelperCandidate";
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

fn serve(handle: SERVICE_STATUS_HANDLE, stop: CancellationToken) -> io::Result<()> {
    status(handle, SERVICE_START_PENDING, 0)?;
    if !current_process_is_local_system()? {
        return Err(denied());
    }
    let mut config = ProtectedDiagnosticService::open()?;
    let owner = config.owner()?;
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

pub fn run() -> io::Result<()> {
    if std::env::args_os().len() != 1 || !current_process_is_local_system()? {
        return Err(denied());
    }
    let mut name: Vec<u16> = SERVICE.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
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
