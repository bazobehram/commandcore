import runpy
from pathlib import Path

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
