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
        == "keyguard"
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


def test_ui_evidence_counts_only_candidate_labels():
    import xml.etree.ElementTree as ET

    root = ET.fromstring(
        '<hierarchy><node package="other" text="NOT ENROLLED"/>'
        '<node package="app.commandcore.agent" text="READY TO ENROLL"/>'
        '<node package="app.commandcore.agent" text="Enroll &amp; Connect"/></hierarchy>'
    )
    assert lab["ui_tree_summary"](root) == {
        "nodes": 3,
        "agent_nodes": 2,
        "package_categories": ["agent", "other"],
        "not_enrolled": False,
        "ready_to_enroll": True,
        "enroll_button": True,
    }


def test_find_rejects_wrong_package(monkeypatch):
    import xml.etree.ElementTree as ET

    root = ET.fromstring(
        '<hierarchy><node package="other" text="NOT ENROLLED"/></hierarchy>'
    )
    monkeypatch.setitem(lab["find"].__globals__, "nodes", lambda: root.iter("node"))
    assert lab["find"]("NOT ENROLLED") is None


def test_ui_dump_error_cannot_read_stale_tree(monkeypatch):
    import xml.etree.ElementTree as ET

    calls = []

    def fake_adb(*args):
        calls.append(args)
        return "ERROR: could not get idle state" if "uiautomator" in args else ""

    monkeypatch.setitem(lab["nodes"].__globals__, "adb", fake_adb)
    with pytest.raises(ET.ParseError):
        lab["nodes"]()
    assert lab["UI_OBSERVATIONS"]["last"] == {"kind": "idle_timeout"}
    assert not any("cat" in call for call in calls)
    assert lab["dump_category"]("ERROR: null root node returned") == "null_root"


def test_window_diagnostics_are_bounded_to_agent():
    sample = """mCurrentFocus=null
    Window #1 Window{abc u0 app.commandcore.agent/.MainActivity}:
      mHasSurface=true mSurfaceShown=false mDrawState=READY_TO_SHOW
    Window #2 Window{def u0 private.package/.Secret}:
      mHasSurface=true mSurfaceShown=true mDrawState=HAS_DRAWN
    """
    assert lab["window_observation"](sample) == {
        "agent_windows": 1,
        "has_surface": True,
        "surface_shown": False,
        "has_drawn": False,
        "ready_to_show": True,
        "focus_null": True,
    }


def test_launch_diagnostics_do_not_reveal_activities():
    assert lab["launch_observation"](
        "Status: ok\nLaunchState: COLD\nActivity: app.commandcore.agent/.MainActivity"
    ) == {"status": "ok", "state": "COLD", "agent_activity": True}
    assert lab["launch_observation"](
        "Status: unexpected\nActivity: private.package/.Secret"
    ) == {"status": "other", "state": "unknown", "agent_activity": False}


def test_focus_classifies_overlay_without_activity_name():
    categorize = lab["focus_category"]
    assert (
        categorize("  mCurrentFocus=Window{123 u0 NotificationShade}")
        == "notification_shade"
    )
    assert (
        categorize("  mCurrentFocus=Window{123 u0 Splash Screen app.commandcore.agent}")
        == "splash"
    )
    assert categorize("  mCurrentFocus=Window{123 u0 InputMethod}") == "input_method"
    assert (
        categorize("  mCurrentFocus=Window{123 u0 private title}")
        == "unclassified_window"
    )


def test_first_run_controls_require_same_candidate_hierarchy(monkeypatch):
    import xml.etree.ElementTree as ET

    items = ET.fromstring(
        '<hierarchy><node package="app.commandcore.agent" text="NOT ENROLLED"/>'
        '<node package="app.commandcore.agent" text="Grant Storage"/>'
        '<node package="other" text="Enable Screen Control"/></hierarchy>'
    )
    monkeypatch.setitem(
        lab["first_run_controls_visible"].__globals__,
        "nodes",
        lambda: items.iter("node"),
    )
    assert not lab["first_run_controls_visible"]()
    items[-1].set("package", "app.commandcore.agent")
    assert lab["first_run_controls_visible"]()


def test_first_launch_screenshot_only_png(monkeypatch, tmp_path):
    png = b"\x89PNG\r\n\x1a\n" + b"test"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, stdout=png),
    )
    assert lab["first_launch_screenshot"](tmp_path / "evidence.json")
    assert (tmp_path / "mobile-first-launch.png").read_bytes() == png
