"""Exercise a newly installed debug APK through its real Android first-run UI.

Emulators only, no external enrollment or permission grants. No private keys
or XML dumps are published. Any failed observation prevents PASS.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PKG = "app.commandcore.agent"
SERIAL = "emulator-5554"
ACTIVITY = PKG + "/.MainActivity"


def adb(*args: str, check: bool = True, timeout: int = 45) -> str:
    return subprocess.run(
        ["adb", "-s", SERIAL, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    ).stdout.strip()


def verify_emulator(serials: str, qemu: str) -> bool:
    devices = [
        line.split()[0]
        for line in serials.splitlines()
        if line.strip() and not line.startswith("List of devices")
    ]
    return devices == [SERIAL] and qemu == "1"


def wait_for(fn, timeout=40, *, observation="UI or device observation"):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            value = fn()
            if value:
                return value
        except (subprocess.SubprocessError, ET.ParseError):
            pass
        time.sleep(1)
    raise RuntimeError(f"{observation} timed out")


def nodes():
    # Some Android builds report a dump error without a nonzero exit code.
    # Never treat the previous successful dump as a new observation.
    path = "/sdcard/cc-lab.xml"
    adb("shell", "rm", "-f", path)
    adb("shell", "uiautomator", "dump", path)
    return ET.fromstring(adb("shell", "cat", path)).iter("node")


def find(label: str, *, prefix=False):
    return next(
        (
            n
            for n in nodes()
            if (
                n.get("text", "").startswith(label)
                if prefix
                else n.get("text") == label
            )
        ),
        None,
    )


def center(bounds: str) -> tuple[str, str]:
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", bounds))
    if x2 <= x1 or y2 <= y1:
        raise ValueError("empty UI bounds")
    return str((x1 + x2) // 2), str((y1 + y2) // 2)


def tap(label: str, *, prefix=False):
    # Size/density are configured before boot on this disposable emulator.
    def visible():
        n = find(label, prefix=prefix)
        return n if n is not None else False

    for _ in range(4):
        n = visible()
        if n is not False:
            adb("shell", "input", "tap", *center(n.attrib["bounds"]))
            return
        adb("shell", "input", "swipe", "500", "1500", "500", "400", "450")
    raise RuntimeError(f"UI control unavailable: {label}")


def prefs():
    raw = adb("shell", "run-as", PKG, "cat", "shared_prefs/commandcore_agent.xml")
    # Only the public-key fingerprint and non-secret booleans leave this scope.
    items = {n.attrib.get("name"): n.text for n in ET.fromstring(raw)}
    public = items.get("public_key_b64")
    assert public
    assert not items.get("device_id") and not items.get("device_token")
    return hashlib.sha256(public.encode()).hexdigest(), items.get("ceiling", "STANDARD")


def focus_category(window_dump: str) -> str:
    # Return only a fixed category, not activity details or UI text.
    current = re.search(r"mCurrentFocus=.*?\s([\w.]+)/", window_dump)
    package = current.group(1) if current else ""
    if package == PKG:
        return "agent"
    if package == "com.android.systemui":
        return "system_ui"
    if "permissioncontroller" in package:
        return "permission_controller"
    if "launcher" in package:
        return "launcher"
    return "other" if package else "unknown"


def resumed_category(activity_dump: str) -> str:
    # Activity state is distinct from window focus: a process can be alive
    # and resumed but have no rendered/focused window.
    current = re.search(
        r"(?:topResumedActivity|mResumedActivity|ResumedActivity)\s*[:=]\s*.*?\s([\w.]+)/",
        activity_dump,
    )
    return (
        focus_category(f"mCurrentFocus=Window{{0 u0 {current.group(1)}/.Activity}}")
        if current
        else "unknown"
    )


def geometry_ready(size: str, density: str) -> bool:
    return (
        size.strip() == "Physical size: 1080x1920"
        and density.strip() == "Physical density: 240"
    )


def failure_diagnostics() -> dict:
    # Bounded read-only diagnostics, on the verified disposable emulator only.
    # No raw dumps, preferences, UI text, or logcat enter the report.
    diagnostics = {}
    for name, probe in (
        ("focus", lambda: focus_category(adb("shell", "dumpsys", "window"))),
        (
            "resumed",
            lambda: resumed_category(adb("shell", "dumpsys", "activity", "activities")),
        ),
        (
            "native_geometry_ready",
            lambda: geometry_ready(
                adb("shell", "wm", "size"), adb("shell", "wm", "density")
            ),
        ),
        (
            "agent_process_running",
            lambda: bool(adb("shell", "pidof", PKG, check=False)),
        ),
        ("not_enrolled_visible", lambda: find("NOT ENROLLED") is not None),
    ):
        try:
            diagnostics[name] = probe()
        except (
            OSError,
            RuntimeError,
            ValueError,
            subprocess.SubprocessError,
            ET.ParseError,
        ):
            diagnostics[name] = "unavailable"
    return diagnostics


def package_manager_ready() -> bool:
    # PM can lag behind sys.boot_completed and launcher readiness. Observe a
    # real framework package query, not just the presence of the service.
    return adb("shell", "pm", "path", "android").startswith("package:")


def install_apk(apk: Path) -> None:
    # Installation writes and verifies the APK and may trigger dexopt on a
    # cold emulator. Give this single operation a separate bounded deadline
    # without retrying or extending any UI observation.
    assert "Success" in adb("install", "-t", str(apk), timeout=180)


def launch():
    result = adb("shell", "am", "start", "-W", "-n", ACTIVITY)
    if "Error:" in result or "Status: timeout" in result:
        raise RuntimeError("Android activity launch did not complete")
    # Account for slow first-run UI on a busy hosted emulator, but never
    # convert an unobserved UI into a pass.
    wait_for(
        lambda: find("NOT ENROLLED") is not None,
        timeout=90,
        observation="NOT ENROLLED screen",
    )


def main() -> int:
    apk, output = map(Path, sys.argv[1:])
    report = {
        "source_commit": os.environ["GITHUB_SHA"],
        "apk_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
        "status": "FAIL",
        "checks": {},
        "limits": [
            "debug APK, not production signed APK or store installation",
            "x86_64 emulator; ARM64 physical phone and OEM background restrictions not tested",
            "first-run UI and local identity; no remote enrollment, remote operations or approval claim",
        ],
    }
    safe = False
    try:
        assert os.getenv("GITHUB_ACTIONS") == "true"
        listing = subprocess.check_output(["adb", "devices"], text=True)
        assert verify_emulator(listing, adb("shell", "getprop", "ro.kernel.qemu"))
        api = int(adb("shell", "getprop", "ro.build.version.sdk"))
        arch = adb("shell", "getprop", "ro.product.cpu.abi")
        assert api == int(os.environ["LAB_API"]) and arch == "x86_64"
        report.update(
            api=api,
            architecture=arch,
            os_version=adb("shell", "getprop", "ro.build.version.release"),
        )
        assert not adb("shell", "pm", "path", PKG, check=False)
        safe = True
        report["phase"] = "emulator_display_ready"
        # Geometry is provisioned before boot. Never resize/reconfigure the
        # display right before launching the exact candidate.
        wait_for(
            lambda: geometry_ready(
                adb("shell", "wm", "size"), adb("shell", "wm", "density")
            ),
            timeout=60,
            observation="native emulator display geometry",
        )
        # Wake/dismiss only the disposable test emulator before first launch.
        adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        adb("shell", "input", "keyevent", "82")
        adb("shell", "wm", "dismiss-keyguard", check=False)
        wait_for(
            lambda: (
                focus_category(adb("shell", "dumpsys", "window"))
                not in {"unknown", "system_ui"}
            ),
            timeout=60,
            observation="interactive emulator window",
        )
        report["phase"] = "emulator_package_manager_ready"
        wait_for(
            package_manager_ready,
            timeout=90,
            observation="framework package manager query",
        )
        report["phase"] = "first_install"
        install_apk(apk)
        report["phase"] = "first_launch"
        launch()
        key, ceiling = wait_for(prefs, observation="local agent identity")
        assert ceiling == "STANDARD"
        package = adb("shell", "dumpsys", "package", PKG)
        version = re.search(r"versionName=([^\s]+)", package).group(1)
        assert (
            version
            == (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
        )
        assert (
            "android.permission.BIND_ACCESSIBILITY_SERVICE: granted=true" not in package
        )
        assert "android.permission.MANAGE_EXTERNAL_STORAGE: granted=true" not in package
        assert PKG not in adb(
            "shell", "settings", "get", "secure", "enabled_accessibility_services"
        )
        if api >= 30:
            assert (
                "allow"
                not in adb(
                    "shell", "appops", "get", PKG, "MANAGE_EXTERNAL_STORAGE"
                ).lower()
            )
        else:
            assert (
                "android.permission.READ_EXTERNAL_STORAGE: granted=true" not in package
            )
        assert find("Grant Storage") is not None
        assert find("Enable Screen Control") is not None
        report["version"] = version
        report["checks"]["fresh_install_default_standard_no_optional_grants"] = True
        report["phase"] = "read_only_and_restart"
        tap("READ_ONLY (", prefix=True)
        wait_for(lambda: prefs()[1] == "READ_ONLY", observation="READ_ONLY policy")
        adb("shell", "am", "force-stop", PKG)
        launch()
        assert prefs() == (key, "READ_ONLY")
        report["checks"]["local_identity_and_read_only_survive_restart"] = True
        # Verify the real app refuses malformed server input before it can
        # contact any external server. Do not tap until the input is exact.
        report["phase"] = "invalid_server_refusal"
        tap("https://commandcore.app")
        adb("shell", "input", "keyevent", "123")
        adb("shell", "input", "keyevent", *["67"] * 40)
        adb("shell", "input", "text", "invalid")
        adb("shell", "input", "keyevent", "4")
        wait_for(lambda: find("invalid") is not None)
        tap("Enroll & Connect")
        adb("shell", "input", "swipe", "500", "400", "500", "1500", "450")
        wait_for(lambda: find("Enrollment error:", prefix=True) is not None)
        assert prefs()[0] == key
        report["checks"]["invalid_server_denied_without_enrollment"] = True
        report["phase"] = "uninstall"
        assert "Success" in adb("uninstall", PKG)
        assert not adb("shell", "pm", "path", PKG, check=False)
        report["phase"] = "reinstall"
        install_apk(apk)
        report["phase"] = "reinstall_launch"
        launch()
        new_key, new_ceiling = wait_for(prefs)
        assert new_key != key and new_ceiling == "STANDARD"
        report["checks"]["uninstall_reinstall_new_identity"] = True
        report["status"] = "PASS"
        report["phase"] = "complete"
    except (
        AssertionError,
        OSError,
        RuntimeError,
        ValueError,
        AttributeError,
        subprocess.SubprocessError,
        ET.ParseError,
    ) as exc:
        report["reason"] = type(exc).__name__ + ": " + str(exc)[:300]
        if safe:
            report["diagnostics"] = failure_diagnostics()
    finally:
        if safe:
            adb("uninstall", PKG, check=False)
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
