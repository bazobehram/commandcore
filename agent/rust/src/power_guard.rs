//! Temporary, task-scoped requests to prevent operating-system idle sleep.
//! No power-plan changes, privileged escalation, or permanent wake locks.
use std::sync::atomic::{AtomicBool, Ordering};

static WARNED: AtomicBool = AtomicBool::new(false);

pub(crate) fn protects(tool: &str) -> bool {
    // Status polling and explicit system power actions must not keep a host awake.
    matches!(
        tool,
        "shell.exec"
            | "process.start"
            | "fs.write"
            | "fs.patch"
            | "fs.search"
            | "fs.copy"
            | "fs.move"
            | "fs.delete"
            | "fs.read"
            | "transfer.upload"
            | "transfer.download"
            | "git.run"
            | "docker.exec"
            | "docker.run"
            | "services.manage"
            | "package.install"
            | "agent.update.stage"
            | "agent.update.activate"
            | "agent.update.rollback"
    )
}

pub(crate) struct SleepGuard {
    #[cfg(target_os = "linux")]
    _child: tokio::process::Child,
    #[cfg(windows)]
    _release: std::sync::mpsc::Sender<()>,
}

impl SleepGuard {
    pub(crate) async fn for_tool(tool: &str) -> Option<Self> {
        if protects(tool) {
            Self::acquire().await
        } else {
            None
        }
    }

    pub(crate) async fn acquire() -> Option<Self> {
        let result = Self::native().await;
        if result.is_none() && !WARNED.swap(true, Ordering::Relaxed) {
            eprintln!("CommandCore: native sleep protection unavailable; OS power policy remains in control");
        }
        result
    }

    #[cfg(target_os = "linux")]
    async fn native() -> Option<Self> {
        use std::process::Stdio;
        use tokio::process::Command;

        // Fixed executable and fixed child script; the task cannot inject into
        // this command. The pipe closes on normal completion, cancellation or
        // process exit. The inhibitor is held by systemd-inhibit while the
        // child waits for EOF; kill_on_drop also handles startup failure.
        let mut command = Command::new("/usr/bin/systemd-inhibit");
        command.args([
            "--what=sleep",
            "--mode=block",
            "--who=CommandCore",
            "--why=Active authorized task",
            "--",
            "/bin/sh",
            "-c",
            "printf R; exec /bin/cat >/dev/null",
        ]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        Self::start_linux(command).await
    }

    #[cfg(target_os = "linux")]
    async fn start_linux(mut command: tokio::process::Command) -> Option<Self> {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let mut child = command.spawn().ok()?;
        let mut marker = [0u8; 1];
        let mut stdout = child.stdout.take()?;
        // Short bound also fits the independent job worker's startup budget.
        match tokio::time::timeout(Duration::from_millis(500), stdout.read_exact(&mut marker)).await
        {
            Ok(Ok(_)) if marker == *b"R" => Some(Self { _child: child }),
            _ => None,
        }
    }

    #[cfg(windows)]
    async fn native() -> Option<Self> {
        use std::{sync::mpsc, time::Duration};
        use tokio::sync::oneshot;

        const ES_CONTINUOUS: u32 = 0x8000_0000;
        const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetThreadExecutionState(flags: u32) -> u32;
        }

        // The Windows request belongs to the calling OS thread, not a Tokio
        // task that may migrate between threads. Each guard owns a dedicated
        // thread and a release channel; dropping the guard releases the lock.
        let (release, done) = mpsc::channel::<()>();
        let (ready, acquired) = oneshot::channel();
        std::thread::Builder::new()
            .name("cc-sleep-guard".into())
            .spawn(move || {
                let active =
                    unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) != 0 };
                if ready.send(active).is_ok() && active {
                    let _ = done.recv();
                }
                if active {
                    unsafe {
                        SetThreadExecutionState(ES_CONTINUOUS);
                    }
                }
            })
            .ok()?;
        match tokio::time::timeout(Duration::from_millis(500), acquired).await {
            Ok(Ok(true)) => Some(Self { _release: release }),
            _ => None,
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    async fn native() -> Option<Self> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_polling_and_explicit_power_actions_do_not_inhibit_sleep() {
        for tool in [
            "system.info",
            "system.metrics",
            "process.status",
            "process.list",
            "process.output",
            "system.shutdown",
            "system.reboot",
        ] {
            assert!(!protects(tool));
        }
        for tool in [
            "shell.exec",
            "process.start",
            "transfer.upload",
            "docker.exec",
        ] {
            assert!(protects(tool));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inhibitor_requires_ready_marker() {
        use std::process::Stdio;
        use tokio::process::Command;
        let mut fail = Command::new("/bin/sh");
        fail.args(["-c", "exit 1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        assert!(SleepGuard::start_linux(fail).await.is_none());
        let mut ready = Command::new("/bin/sh");
        ready
            .args(["-c", "printf R; exec /bin/cat >/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let guard = SleepGuard::start_linux(ready).await.expect("ready");
        let pid = guard._child.id().expect("live child");
        drop(guard);
        for _ in 0..50 {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("inhibitor child survived guard drop");
    }
}
