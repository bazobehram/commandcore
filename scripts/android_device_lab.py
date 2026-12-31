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


def adb(*args: str, check: bool = True) -> str:
    return subprocess.run(
        ["adb", "-s", SERIAL, *args],
        capture_output=True,
        text=True,
        timeout=45,
        check=check,
    ).stdout.strip()


def verify_emulator(serials: str, qemu: str) -> bool:
    devices = [
        line.split()[0]
        for line in serials.splitlines()
        if line.strip() and not line.startswith("List of devices")
    ]
    return devices == [SERIAL] and qemu == "1"


def wait_for(fn, timeout=40):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            value = fn()
            if value:
                return value
        except (subprocess.SubprocessError, ET.ParseError):
            pass
        time.sleep(1)
    raise RuntimeError("UI or device observation timed out")


def nodes():
    adb("shell", "uiautomator", "dump", "/sdcard/cc-lab.xml")
    return ET.fromstring(adb("shell", "cat", "/sdcard/cc-lab.xml")).iter("node")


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
    # Size/density are set only on this disposable emulator.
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


def launch():
    adb("shell", "am", "start", "-W", "-n", ACTIVITY)
    wait_for(lambda: find("NOT ENROLLED") is not None)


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
        adb("shell", "wm", "size", "1080x1920")
        adb("shell", "wm", "density", "240")
        adb("shell", "input", "keyevent", "82")
        assert "Success" in adb("install", "-t", str(apk))
        launch()
        key, ceiling = wait_for(prefs)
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
        tap("READ_ONLY (", prefix=True)
        wait_for(lambda: prefs()[1] == "READ_ONLY")
        adb("shell", "am", "force-stop", PKG)
        launch()
        assert prefs() == (key, "READ_ONLY")
        report["checks"]["local_identity_and_read_only_survive_restart"] = True
        # Verify the real app refuses malformed server input before it can
        # contact any external server. Do not tap until the input is exact.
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
        assert "Success" in adb("uninstall", PKG)
        assert not adb("shell", "pm", "path", PKG, check=False)
        assert "Success" in adb("install", "-t", str(apk))
        launch()
        new_key, new_ceiling = wait_for(prefs)
        assert new_key != key and new_ceiling == "STANDARD"
        report["checks"]["uninstall_reinstall_new_identity"] = True
        report["status"] = "PASS"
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
    finally:
        if safe:
            adb("uninstall", PKG, check=False)
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
