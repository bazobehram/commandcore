import runpy
import subprocess
from pathlib import Path

import pytest

lab = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/android_device_lab.py")
)


def test_only_disposable_emulator_is_allowed():
    assert lab["verify_emulator"](
        "List of devices attached\nemulator-5554\tdevice\n", "1"
    )
    assert not lab["verify_emulator"](
        "List of devices attached\nphysical\tdevice\n", "0"
    )
    assert not lab["verify_emulator"](
        "List of devices attached\nemulator-5554\tdevice\nphysical\tdevice", "1"
    )
    assert not lab["verify_emulator"](
        "List of devices attached\nemulator-5554\tdevice", "0"
    )


def test_ui_tap_coordinates():
    assert lab["center"]("[10,20][50,80]") == ("30", "50")


def test_focus_category_is_bounded():
    categorize = lab["focus_category"]
    assert (
        categorize("mCurrentFocus=Window{123 u0 app.commandcore.agent/.MainActivity}")
        == "agent"
    )
    assert (
        categorize("mCurrentFocus=Window{123 u0 com.android.systemui/.Keyguard}")
        == "system_ui"
    )
    assert (
        categorize(
            "mCurrentFocus=Window{123 u0 com.google.android.permissioncontroller/.Dialog}"
        )
        == "permission_controller"
    )
    assert (
        categorize("mCurrentFocus=Window{123 u0 com.android.launcher3/.Home}")
        == "launcher"
    )
    assert (
        categorize("mCurrentFocus=Window{123 u0 private.package/.PrivateActivity}")
        == "other"
    )
    assert categorize("mCurrentFocus=null") == "unknown"


def test_nodes_remove_stale_dump(monkeypatch):
    calls = []

    def fake_adb(*args, **kwargs):
        calls.append(args)
        if args[:2] == ("shell", "cat"):
            raise subprocess.CalledProcessError(1, args)
        return ""

    monkeypatch.setitem(lab["nodes"].__globals__, "adb", fake_adb)
    with pytest.raises(subprocess.CalledProcessError):
        lab["nodes"]()
    assert calls == [
        ("shell", "rm", "-f", "/sdcard/cc-lab.xml"),
        ("shell", "uiautomator", "dump", "/sdcard/cc-lab.xml"),
        ("shell", "cat", "/sdcard/cc-lab.xml"),
    ]


def test_launch_error_cannot_be_reported_as_pass(monkeypatch):
    monkeypatch.setitem(
        lab["launch"].__globals__, "adb", lambda *args, **kwargs: "Error: launch failed"
    )
    with pytest.raises(RuntimeError, match="launch did not complete"):
        lab["launch"]()


def test_resumed_category_independent_of_window_focus():
    categorize = lab["resumed_category"]
    assert (
        categorize(
            "topResumedActivity=ActivityRecord{123 u0 app.commandcore.agent/.MainActivity t7}"
        )
        == "agent"
    )
    assert (
        categorize(
            "mResumedActivity: ActivityRecord{123 u0 com.android.launcher3/.Home t1}"
        )
        == "launcher"
    )
    assert categorize("topResumedActivity=null") == "unknown"


def test_geometry_requires_native_display_without_overrides():
    assert lab["geometry_ready"]("Physical size: 1080x1920", "Physical density: 240")
    assert not lab["geometry_ready"](
        "Physical size: 320x640\nOverride size: 1080x1920", "Physical density: 240"
    )
    assert not lab["geometry_ready"](
        "Physical size: 1080x1920", "Physical density: 160\nOverride density: 240"
    )


def test_install_has_separate_bounded_timeout_without_retry(monkeypatch):
    calls = []

    def fake_adb(*args, **kwargs):
        calls.append((args, kwargs))
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setitem(lab["install_apk"].__globals__, "adb", fake_adb)
    with pytest.raises(subprocess.TimeoutExpired):
        lab["install_apk"](Path("candidate.apk"))
    assert calls == [(("install", "-t", "candidate.apk"), {"timeout": 180})]


def test_install_requires_success(monkeypatch):
    monkeypatch.setitem(
        lab["install_apk"].__globals__, "adb", lambda *args, **kwargs: "Failure"
    )
    with pytest.raises(AssertionError):
        lab["install_apk"](Path("candidate.apk"))


def test_package_manager_ready_requires_framework_path(monkeypatch):
    monkeypatch.setitem(
        lab["package_manager_ready"].__globals__, "adb", lambda *args: ""
    )
    assert not lab["package_manager_ready"]()
    monkeypatch.setitem(
        lab["package_manager_ready"].__globals__,
        "adb",
        lambda *args: "package:/system/framework/framework-res.apk",
    )
    assert lab["package_manager_ready"]()
