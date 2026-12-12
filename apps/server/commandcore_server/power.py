"""Cross-account-safe remote power commands; all machines use the same flow.

An offline Agent cannot execute commands. A separate authorized online Agent
sends a LAN Wake-on-LAN packet, while the control plane records expected sleep.
Never equate a sent magic packet with a verified wake.
"""

from __future__ import annotations

import base64
import gzip
import shlex


def _validate_recovery_seconds(seconds: int | None) -> None:
    if seconds is not None and (type(seconds) is not int or not 120 <= seconds <= 600):
        raise ValueError("invalid_recovery_seconds")


def _linux_guarded_suspend(seconds: int) -> str:
    # Never overwrite an existing RTC alarm or change the host's wake policy.
    script = (
        "command -v systemctl >/dev/null 2>&1 || exit 71;"
        " command -v nohup >/dev/null 2>&1 || exit 72;"
        " command -v rtcwake >/dev/null 2>&1 || exit 73;"
        " r=/sys/class/rtc/rtc0;"
        ' test -r "$r/wakealarm" && test -w "$r/wakealarm" &&'
        ' test "$(cat "$r/device/power/wakeup")" = enabled &&'
        ' test -z "$(cat "$r/wakealarm")" || exit 73;'
        f" rtcwake -d /dev/rtc0 -m no -s {seconds} >/dev/null || exit 73;"
        ' test -n "$(cat "$r/wakealarm")" || exit 73;'
        ' nohup sh -c "sleep 5; systemctl suspend"'
        " </dev/null >/dev/null 2>&1 & echo SUSPEND_SCHEDULED"
    )
    return "sh -c " + shlex.quote(script)


# A detached Windows process owns the timer until suspend returns. The parent
# must see the ready event before releasing the commit event. A timeout or an
# unsupported wake timer therefore cannot silently schedule an unguarded sleep.
# Uses an absolute FILETIME, because relative timers on modern Windows exclude
# time spent asleep. No registry, power-plan or scheduled-task changes.
_WINDOWS_RECOVERY_CHILD = r"""
$ErrorActionPreference='Stop'
$r=[Threading.EventWaitHandle]::OpenExisting('Local\CCWakeReady__ID__')
$g=[Threading.EventWaitHandle]::OpenExisting('Local\CCWakeGo__ID__')
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CCWake {
 [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint LowPart; public int HighPart; }
 [StructLayout(LayoutKind.Sequential)] public struct TP { public uint Count; public LUID Luid; public uint Attributes; }
 [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LookupPrivilegeValue(string s,string n,out LUID l);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t,bool d,ref TP p,uint n,IntPtr x,IntPtr y);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern IntPtr CreateWaitableTimer(IntPtr a,bool m,IntPtr n);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool SetWaitableTimer(IntPtr h,ref long due,int period,IntPtr cb,IntPtr arg,bool resume);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool CancelWaitableTimer(IntPtr h);
 [DllImport("kernel32.dll")] public static extern void SetLastError(uint e);
 [DllImport("powrprof.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.U1)] public static extern bool SetSuspendState([MarshalAs(UnmanagedType.U1)] bool h,[MarshalAs(UnmanagedType.U1)] bool f,[MarshalAs(UnmanagedType.U1)] bool w);
 public static bool EnableSuspendPrivilege() {
  IntPtr t; if(!OpenProcessToken(GetCurrentProcess(),0x28,out t)) return false;
  try { LUID l; if(!LookupPrivilegeValue(null,"SeShutdownPrivilege",out l)) return false;
   TP p=new TP {Count=1,Luid=l,Attributes=2};
   SetLastError(0);
   return AdjustTokenPrivileges(t,false,ref p,0,IntPtr.Zero,IntPtr.Zero) && Marshal.GetLastWin32Error()==0;
  } finally { CloseHandle(t); }
 }
}
"@
$h=[IntPtr]::Zero
try {
 if(![CCWake]::EnableSuspendPrivilege()){throw 'suspend_privilege_unavailable'}
 $h=[CCWake]::CreateWaitableTimer([IntPtr]::Zero,$false,[IntPtr]::Zero)
 if($h -eq [IntPtr]::Zero){throw 'wake_timer_unavailable'}
 $due=[DateTime]::UtcNow.AddSeconds(__SECONDS__).ToFileTimeUtc()
 [CCWake]::SetLastError(0)
 $armed=[CCWake]::SetWaitableTimer($h,[ref]$due,0,[IntPtr]::Zero,[IntPtr]::Zero,$true)
 $err=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
 if(!$armed -or $err -eq 50){throw 'wake_timer_unavailable'}
 [void]$r.Set()
 if(!$g.WaitOne(5000)){throw 'suspend_commit_missing'}
 Start-Sleep -Seconds 5
 if(![CCWake]::SetSuspendState($false,$false,$false)){throw 'suspend_failed'}
} finally {
 if($h -ne [IntPtr]::Zero){[void][CCWake]::CancelWaitableTimer($h);[void][CCWake]::CloseHandle($h)}
 $r.Dispose();$g.Dispose()
}
"""


def _windows_guarded_suspend(seconds: int) -> str:
    child = _WINDOWS_RECOVERY_CHILD.replace("__SECONDS__", str(seconds))
    parent = r"""
$ErrorActionPreference='Stop'
$id=[Guid]::NewGuid().ToString('N')
$r=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,('Local\CCWakeReady'+$id))
$g=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,('Local\CCWakeGo'+$id))
try {
 $child=@'
__CHILD__
'@
 $child=$child.Replace('__ID__',$id)
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
 $null=Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -PassThru
 if(!$r.WaitOne(5000)){Write-Output RECOVERY_UNAVAILABLE;exit 73}
 [void]$g.Set()
 Write-Output SUSPEND_SCHEDULED
} finally {$r.Dispose();$g.Dispose()}
""".replace("__CHILD__", child)
    # Compress the fixed script to stay below cmd.exe's command-line limit.
    compressed = base64.b64encode(gzip.compress(parent.encode(), mtime=0)).decode()
    bootstrap = (
        "$m=[IO.MemoryStream]::new([Convert]::FromBase64String('"
        + compressed
        + "'));$z=[IO.Compression.GzipStream]::new($m,[IO.Compression.CompressionMode]::Decompress);"
        "$r=[IO.StreamReader]::new($z);& ([ScriptBlock]::Create($r.ReadToEnd()))"
    )
    encoded = base64.b64encode(bootstrap.encode("utf-16le")).decode("ascii")
    return "powershell -NoProfile -NonInteractive -EncodedCommand " + encoded


def suspend_command(platform: str, recovery_seconds: int | None = None) -> str:
    """Schedule after the Agent acknowledges; never block an RPC on suspend."""
    _validate_recovery_seconds(recovery_seconds)
    family = platform.lower()
    if recovery_seconds is not None:
        if "linux" in family:
            return _linux_guarded_suspend(recovery_seconds)
        if "windows" in family or family in {"win", "win32", "win64"}:
            return _windows_guarded_suspend(recovery_seconds)
        raise ValueError("suspend_unsupported_platform")
    if "linux" in family:
        return (
            "sh -c 'command -v systemctl >/dev/null 2>&1 || exit 71;"
            " command -v nohup >/dev/null 2>&1 || exit 72;"
            ' nohup sh -c "sleep 5; systemctl suspend"'
            " </dev/null >/dev/null 2>&1 & echo SUSPEND_SCHEDULED'"
        )
    if "windows" in family or family in {"win", "win32", "win64"}:
        script = (
            "Start-Sleep -Seconds 5;"
            "Add-Type -TypeDefinition 'using System.Runtime.InteropServices; "
            "public class CommandCoreNative { "
            '[DllImport("powrprof.dll",SetLastError=true)] '
            "public static extern bool SetSuspendState(bool hibernate, "
            "bool forceCritical, bool disableWakeEvent); }';"
            "[CommandCoreNative]::SetSuspendState($false,$false,$false)"
        )
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        return (
            "powershell -NoProfile -NonInteractive -Command "
            '"Start-Process -FilePath powershell.exe -WindowStyle Hidden '
            f"-ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','{encoded}');"
            ' Write-Output SUSPEND_SCHEDULED"'
        )
    raise ValueError("suspend_unsupported_platform")


# This conservative Linux probe is run only when a user explicitly enables
# automatic sleep. Unknown/readiness-tool failures reject sleep.
_LINUX_IDLE_PROBE = r"""
import os, subprocess, sys
def run(argv, timeout=3):
    p=subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout
try:
    if os.getloadavg()[0] > max(0.35, (os.cpu_count() or 1)*0.2):
        sys.exit(10)
    result, who=run(["who"])
    if result != 0 or who.strip():
        sys.exit(11)
    result, sockets=run(["ss","-H","-lnt"])
    if result != 0:
        sys.exit(12)
    for line in sockets.splitlines():
        parts=line.split()
        if len(parts)<4: sys.exit(13)
        addr=parts[3]
        # Allow the SSH listener; any other TCP service may be serving users.
        if not (addr.endswith(":22") or addr.endswith("]:22")):
            sys.exit(14)
    if os.path.exists("/run/docker.sock") or os.path.exists("/var/run/docker.sock"):
        result, containers=run(["docker","ps","-q"])
        if result != 0 or containers.strip():
            sys.exit(15)
    result, inhibitors=run(["systemd-inhibit","--list","--no-pager"])
    if result != 0: sys.exit(16)
    for line in inhibitors.splitlines()[1:]:
        if line.strip() and line.rstrip().endswith("block"):
            sys.exit(17)
    result, processes=run(["ps","-eo","comm="])
    if result != 0: sys.exit(18)
    busy={"rsync","borg","restic","tar","ffmpeg","gcc","cargo","rustc",
          "dpkg","apt","apt-get","scp","make","cmake","ninja","qemu-system"}
    if any(line.strip() in busy for line in processes.splitlines()):
        sys.exit(19)
    print("CC_IDLE_SAFE")
except (OSError, subprocess.TimeoutExpired, ValueError):
    sys.exit(20)
"""


def idle_probe_command(platform: str) -> str:
    if "linux" not in platform.lower():
        raise ValueError("automatic_suspend_platform_unsupported")
    return "python3 -c " + shlex.quote(_LINUX_IDLE_PROBE)
