//! Disposable LocalSystem job lifecycle fixture. No caller-supplied commands,
//! paths, arguments or remote dispatch. Not a production executor.
use std::{
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Threading::{
            CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess,
            WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_INFORMATION,
            STARTUPINFOW,
        },
    },
};

const CHILD_OK: u32 = 42;
const TERMINATED: u32 = 43;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unexpected disposable job result",
    )
}

fn owned(handle: windows_sys::Win32::Foundation::HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

fn one_child(sleep: bool) -> io::Result<()> {
    // Only the currently running protected fixture image can be launched.
    let exe = std::env::current_exe()?;
    if exe.file_name().and_then(|name| name.to_str()) != Some("windows_helper_probe_service.exe") {
        return Err(invalid());
    }
    let dir = exe.parent().ok_or_else(invalid)?;
    let application: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let cwd: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut command = vec![b'"' as u16];
    command.extend(exe.as_os_str().encode_wide());
    command.extend(
        if sleep {
            "\" --job-fixture-wait"
        } else {
            "\" --job-fixture-check"
        }
        .encode_utf16(),
    );
    command.push(0);
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let start = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // No shell, inherited handles, breakaway or unbounded child process tree.
    // Assign the suspended child before allowing it to execute.
    if unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            null(),
            cwd.as_ptr(),
            &start,
            &mut child,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let process = owned(child.hProcess)?;
    let thread = owned(child.hThread)?;
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        let error = io::Error::last_os_error();
        // An unassigned suspended process is not protected by kill-on-close.
        unsafe { TerminateProcess(process.as_raw_handle(), TERMINATED) };
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) } != WAIT_OBJECT_0 {
            return Err(invalid());
        }
        return Err(error);
    }
    if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
        return Err(invalid()); // job drop terminates the assigned child
    }
    let wait =
        unsafe { WaitForSingleObject(process.as_raw_handle(), if sleep { 300 } else { 5000 }) };
    let expected = if sleep {
        if wait != WAIT_TIMEOUT {
            return Err(invalid());
        }
        if unsafe { TerminateJobObject(job.as_raw_handle(), TERMINATED) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) } != WAIT_OBJECT_0 {
            return Err(invalid());
        }
        TERMINATED
    } else {
        if wait != WAIT_OBJECT_0 {
            return Err(invalid());
        }
        CHILD_OK
    };
    let mut exit = 0;
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if exit != expected {
        return Err(invalid());
    }
    Ok(())
}

/// Run a fixed protected-read and timeout check during disposable SCM startup.
/// The helper still refuses all remote execute/cancel requests.
pub fn verify_fixture_job_lifecycle() -> io::Result<()> {
    if !crate::windows_helper_pipe::current_process_is_local_system()? {
        return Err(invalid());
    }
    one_child(false)?;
    one_child(true)
}
