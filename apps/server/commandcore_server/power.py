"""Cross-account-safe remote power commands; all machines use the same flow.

An offline Agent cannot execute commands. A separate authorized online Agent
sends a LAN Wake-on-LAN packet, while the control plane records expected sleep.
Never equate a sent magic packet with a verified wake.
"""

from __future__ import annotations

import base64
import shlex


def suspend_command(platform: str) -> str:
    """Schedule after the Agent acknowledges; never block an RPC on suspend."""
    family = platform.lower()
    if "linux" in family:
        return (
            "sh -c 'command -v systemctl >/dev/null 2>&1 || exit 71;"
            " command -v nohup >/dev/null 2>&1 || exit 72;"
            ' nohup sh -c "sleep 5; systemctl suspend"'
            " </dev/null >/dev/null 2>&1 & echo SUSPEND_SCHEDULED'"
        )
    if "win" in family:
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
