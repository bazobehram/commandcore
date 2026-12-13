import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location(
    "helper_upgrade",
    Path(__file__).resolve().parents[1] / "scripts/prepare_linux_helper_upgrade.py",
)
upgrade = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade)


def test_release_order_and_invalid_versions():
    assert (
        upgrade.version_key("0.9.0-rc8")
        < upgrade.version_key("0.9.0")
        < upgrade.version_key("0.9.6")
    )
    assert upgrade.version_key("0.9.0-rc9") < upgrade.version_key("0.9.0-rc10")
    for v in ("../escape", "latest", "0.9.6\n", "01.9.6"):
        with pytest.raises(ValueError):
            upgrade.version_key(v)


def test_nonroot_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(upgrade.os, "geteuid", lambda: 1000)
    with pytest.raises(PermissionError):
        upgrade.upgrade(tmp_path, tmp_path, tmp_path, "key", "0.9.6", "x86_64", "agent")


@pytest.mark.parametrize("previous", [None, b"previous managed override"])
@pytest.mark.parametrize("failure", [False, True])
def test_activation_keeps_original_runtime_and_rolls_back(
    monkeypatch, previous, failure
):
    old = Path("/opt/commandcore-agent/helper/venv")
    new = Path("/opt/commandcore-agent/helper/releases/0.9.6/venv")
    events = []
    monkeypatch.setattr(
        upgrade, "atomic_override", lambda value: events.append(("override", value))
    )
    monkeypatch.setattr(upgrade, "control", lambda *args: events.append(args))

    def probe(path, version):
        events.append(("probe", path, version))
        if path == new and failure:
            raise RuntimeError("bad candidate")
        return version

    monkeypatch.setattr(upgrade, "probe", probe)
    if failure:
        with pytest.raises(RuntimeError, match="bad candidate"):
            upgrade.activate(new, "0.9.6", old, "0.9.0-rc8", previous)
        assert events[-4:] == [
            ("override", previous),
            ("daemon-reload",),
            ("restart", upgrade.UNIT),
            ("probe", old, "0.9.0-rc8"),
        ]
    else:
        upgrade.activate(new, "0.9.6", old, "0.9.0-rc8", previous)
        assert len(events) == 4
        assert events[-1] == ("probe", new, "0.9.6")
    assert events[0] == ("override", upgrade.override_for(new))


def test_rollback_failure_is_not_reported_as_success(monkeypatch):
    monkeypatch.setattr(upgrade, "atomic_override", lambda value: None)
    monkeypatch.setattr(upgrade, "control", lambda *args: None)

    def fail(*args):
        raise RuntimeError("probe failed")

    monkeypatch.setattr(upgrade, "probe", fail)
    with pytest.raises(RuntimeError, match="rollback not verified"):
        upgrade.activate(Path("/candidate"), "0.9.6", Path("/old"), "0.9.0-rc8", None)
