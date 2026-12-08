//! Disposable Windows CI SCM probe fixture, not a release installer.
//! This executable never executes jobs or advertises Full Control.
#[cfg(windows)]
mod fixture {
    use commandcore_agent_rust::{
        helper::HelperClient,
        windows_helper_config::ProtectedProbeFixture,
        windows_helper_pipe::{
            create_probe_pipe, current_process_is_local_system, WindowsAccountSid,
        },
        windows_helper_server::serve_probe_pipe,
    };
    use std::{
        ffi::c_void,
        io,
        path::PathBuf,
        ptr::{null, null_mut},
        sync::OnceLock,
    };
    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::{
        Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, ERROR_SUCCESS},
        System::Services::*,
    };

    const PIPE: &str = r"\\.\pipe\CommandCorePrivilegedHelperV1";
    const PREFIX: &str = "CommandCoreProbeFixture-";
    static STOP: OnceLock<CancellationToken> = OnceLock::new();

    fn denied() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not an authorized CI fixture",
        )
    }

    fn fixture_root() -> io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        let dir = exe.parent().ok_or_else(denied)?;
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(denied)?;
        let suffix = name.strip_prefix(PREFIX).ok_or_else(denied)?;
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or_else(denied)?);
        if suffix.len() != 32
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
            || dir.parent() != Some(program_files.as_path())
            || exe.file_name().and_then(|n| n.to_str()) != Some("windows_helper_probe_service.exe")
        {
            return Err(denied());
        }
        Ok(dir.to_path_buf())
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

    unsafe extern "system" fn control(
        code: u32,
        _event: u32,
        _data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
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
        // Own-process fixture: SCM supplies the registered service name.
        if argc != 1 || argv.is_null() || unsafe { (*argv).is_null() } {
            return;
        }
        let stop = CancellationToken::new();
        if STOP.set(stop.clone()).is_err() {
            return;
        }
        let handle = unsafe { RegisterServiceCtrlHandlerExW(*argv, Some(control), null()) };
        if handle.is_null() {
            return;
        }
        let result = run_service(handle, stop);
        let _ = status(handle, SERVICE_STOP_PENDING, 0);
        let _ = status(
            handle,
            SERVICE_STOPPED,
            if result.is_ok() { 0 } else { ERROR_GEN_FAILURE },
        );
    }

    // This is the disposable SCM example only. Do not change a different
    // process or the installed Agent's access policy. Allow the independently
    // configured fixture owner only query-limited and synchronize rights.
    fn configure_fixture_process(owner: &WindowsAccountSid) -> io::Result<()> {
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
        fixture_root()?;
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
        // Only the current disposable process object, not its token, service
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

    // The standard-user worker checks actual access without using any
    // successfully opened handle for modification. The CI driver independently
    // obtains the PID from the exact owned SCM fixture registration.
    pub fn process_access_exit() -> Option<i32> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, ERROR_ACCESS_DENIED},
            System::Threading::{
                OpenProcess, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SYNCHRONIZE,
                PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
            },
        };
        let args: Vec<_> = std::env::args().skip(1).collect();
        let mode = args.first()?.as_str();
        if mode != "--process-access-owner" && mode != "--process-access-foreign" {
            return None;
        }
        if args.len() != 2
            || fixture_root().is_err()
            || !matches!(current_process_is_local_system(), Ok(false))
        {
            return Some(38);
        }
        let Ok(pid) = args[1].parse::<u32>() else {
            return Some(38);
        };
        if pid == 0 || pid == std::process::id() {
            return Some(38);
        }
        let query = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        let opened = unsafe { OpenProcess(query, 0, pid) };
        if mode == "--process-access-owner" {
            if opened.is_null() {
                return Some(39);
            }
            unsafe { CloseHandle(opened) };
        } else {
            if !opened.is_null() {
                unsafe { CloseHandle(opened) };
                return Some(40);
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
                return Some(40);
            }
        }
        for access in [
            PROCESS_CREATE_THREAD,
            PROCESS_DUP_HANDLE,
            PROCESS_SET_INFORMATION,
            PROCESS_TERMINATE,
            PROCESS_VM_OPERATION,
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            0x0004_0000, // WRITE_DAC
            0x0008_0000, // WRITE_OWNER
        ] {
            let handle = unsafe { OpenProcess(access, 0, pid) };
            if !handle.is_null() {
                unsafe { CloseHandle(handle) };
                return Some(41);
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
                return Some(41);
            }
        }
        Some(0)
    }

    fn run_service(handle: SERVICE_STATUS_HANDLE, stop: CancellationToken) -> io::Result<()> {
        status(handle, SERVICE_START_PENDING, 0)?;
        if !current_process_is_local_system()? {
            return Err(denied());
        }
        let root = fixture_root()?;
        let mut fixture = ProtectedProbeFixture::open(&root)?;
        let owner = fixture.owner()?;
        configure_fixture_process(&owner)?;
        if fixture.verify_fixture_owner_admission()? {
            commandcore_agent_rust::windows_helper_job::verify_fixture_job_lifecycle()?;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let pipe = create_probe_pipe(&PathBuf::from(PIPE), &owner)?;
            status(handle, SERVICE_RUNNING, 0)?;
            serve_probe_pipe(
                pipe,
                &PathBuf::from(PIPE),
                owner,
                fixture.secret(),
                stop,
                || fixture.check(),
            )
            .await
        })
    }

    // Fixed CI-only child actions. No remotely supplied command or path.
    pub fn job_child_exit() -> Option<i32> {
        let arg = std::env::args_os().nth(1)?;
        if arg != "--job-fixture-check" && arg != "--job-fixture-wait" {
            return None;
        }
        if std::env::args_os().count() != 2 || !current_process_is_local_system().unwrap_or(false) {
            return Some(44);
        }
        let Ok(root) = fixture_root() else {
            return Some(44);
        };
        if arg == "--job-fixture-wait" {
            std::thread::sleep(std::time::Duration::from_secs(30));
            return Some(45);
        }
        Some(
            if std::fs::read(root.join("job-fixture.txt"))
                .is_ok_and(|bytes| bytes == b"commandcore-disposable-job-v1")
            {
                42
            } else {
                44
            },
        )
    }

    // Emit bounded, non-secret diagnostic codes for the credential worker.
    pub fn identity_exit() -> Option<i32> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.first().is_none_or(|arg| arg != "--check-user") {
            return None;
        }
        if args.len() != 2 {
            return Some(32);
        }
        let Some(expected) = args[1].to_str() else {
            return Some(32);
        };
        Some(
            if commandcore_agent_rust::windows_helper_pipe::current_process_matches_account(
                expected,
            )
            .unwrap_or(false)
            {
                42
            } else {
                33
            },
        )
    }

    pub fn probe_exit() -> Option<i32> {
        let arg = std::env::args_os().nth(1)?;
        if arg != "--probe" && arg != "--wrong-service" {
            return None;
        }
        if std::env::args_os().count() != 2 {
            return Some(20);
        }
        let Ok(root) = fixture_root() else {
            return Some(20);
        };
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Some(21);
        };
        let client = HelperClient {
            socket_path: PIPE.into(),
            secret_path: root.join("helper.key"),
        };
        let binary = root.join("windows_helper_probe_service.exe");
        let Some(name) = root.file_name().and_then(|name| name.to_str()) else {
            return Some(20);
        };
        let wrong = root.with_file_name(format!(
            "CommandCoreProbeFixture-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let wrong_binary = wrong.join("windows_helper_probe_service.exe");
        let Some(wrong_name) = wrong.file_name().and_then(|name| name.to_str()) else {
            return Some(20);
        };
        let (expected_name, expected_binary) = if arg == "--wrong-service" {
            (wrong_name, wrong_binary.as_path())
        } else {
            (name, binary.as_path())
        };
        let mut pinned = None;
        Some(
            match runtime.block_on(client.experimental_probe_with_peer_check(|pipe| {
                commandcore_agent_rust::windows_helper_scm::verify_fixture_server(
                    pipe,
                    expected_name,
                    expected_binary,
                    &mut pinned,
                )
            })) {
                Ok(reply)
                    if reply["available"] == false
                        && reply["max_permission_profile"] == "STANDARD"
                        && reply["helper_version"] == env!("CARGO_PKG_VERSION") =>
                {
                    0
                }
                Ok(_) => 28,
                Err(error) => match error.to_string().as_str() {
                    "probe_endpoint" => 22,
                    "probe_connect" => match error
                        .downcast_ref::<io::Error>()
                        .and_then(io::Error::raw_os_error)
                    {
                        Some(2) => 1, // No server after an observed SCM stop.
                        Some(5) => 29,
                        Some(231) => 30,
                        _ => 23,
                    },
                    "probe_peer" => match error
                        .downcast_ref::<io::Error>()
                        .map(io::Error::to_string)
                        .as_deref()
                    {
                        Some("fixture_process_open") => 35,
                        Some("fixture_image_query") => 36,
                        Some("fixture_image_or_liveness") => 37,
                        _ => 34,
                    },
                    "probe_key" => 24,
                    "probe_sign" => 25,
                    "probe_timeout" => 26,
                    "probe_io" => 27,
                    "probe_reply" => 28,
                    _ => 31,
                },
            },
        )
    }

    pub fn run() -> io::Result<()> {
        let root = fixture_root()?;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.len() == 1 && args[0] == "--pipe-denied" {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            return runtime.block_on(async {
                match commandcore_agent_rust::windows_helper_pipe::connect_probe_pipe(
                    &PathBuf::from(PIPE),
                ) {
                    Err(error) if error.raw_os_error() == Some(5) => Ok(()),
                    _ => Err(denied()),
                }
            });
        }
        if !args.is_empty() || !current_process_is_local_system()? {
            return Err(denied());
        }
        let mut name: Vec<u16> = root
            .file_name()
            .ok_or_else(denied)?
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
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
}

fn main() {
    #[cfg(windows)]
    if let Some(code) = fixture::job_child_exit() {
        std::process::exit(code);
    }
    #[cfg(windows)]
    if let Some(code) = fixture::identity_exit() {
        std::process::exit(code);
    }
    #[cfg(windows)]
    if let Some(code) = fixture::process_access_exit() {
        std::process::exit(code);
    }
    #[cfg(windows)]
    if let Some(code) = fixture::probe_exit() {
        std::process::exit(code);
    }
    #[cfg(windows)]
    if fixture::run().is_ok() {
        return;
    }
    eprintln!("Experimental Windows SCM probe fixture failed or unsupported");
    std::process::exit(1);
}
