"""Power lifecycle regressions for managed and self-hosted CommandCore."""

from __future__ import annotations

import base64
import re

import pytest
from commandcore_server.power import idle_probe_command, suspend_command
from test_device_wake import _device, _server


def test_expected_sleep_and_wake_proof_after_offline_reconnect(monkeypatch, tmp_path):
    server = _server(monkeypatch, tmp_path)
    device = _device(server)
    assert server.db.power_policy("owner-one", device)["auto_suspend_enabled"] is False

    # A packet to an unverified offline device is not proof of safe suspend.
    server.db.note_wake_packet(device, "owner-one")
    server.db.mark_online(
        device,
        ip="127.0.0.1",
        agent_version="1.0",
        capabilities={"shell": True},
        agent_protocol_version="1",
    )
    assert server.db.power_policy("owner-one", device)["wake_verified_at"] is None

    server.db.note_sleep_requested(device, "owner-one")
    server.db.mark_offline(device)
    assert server.db.get_device(device)["status"] == "suspended"
    server.db.note_wake_packet(device, "owner-one")
    server.db.mark_online(
        device,
        ip="127.0.0.1",
        agent_version="1.0",
        capabilities={"shell": True},
        agent_protocol_version="1",
    )
    assert server.db.power_policy("owner-one", device)["wake_verified_at"] is not None
    server.db.mark_offline(device)
    assert server.db.get_device(device)["status"] == "offline"


def test_power_policy_is_off_by_default_and_validates_bounds(monkeypatch, tmp_path):
    server = _server(monkeypatch, tmp_path)
    device = _device(server)
    for bad in (0, 14, 241, True, "30"):
        with pytest.raises(ValueError, match="invalid_power_policy"):
            server.db.set_power_policy(
                "owner-one",
                device,
                "owner-one",
                enabled=True,
                idle_minutes=bad,
            )
    policy = server.db.set_power_policy(
        "owner-one", device, "owner-one", enabled=False, idle_minutes=30
    )
    assert policy["auto_suspend_enabled"] is False
    assert policy["idle_minutes"] == 30


def test_suspend_commands_and_conservative_linux_idle_probe():
    linux = suspend_command("Linux")
    assert "SUSPEND_SCHEDULED" in linux
    assert "systemctl suspend" in linux

    windows = suspend_command("Windows")
    encoded = re.search(r"'-EncodedCommand','([^']+)'", windows)
    assert encoded
    script = base64.b64decode(encoded.group(1)).decode("utf-16le")
    assert "SetSuspendState" in script
    assert "powrprof.dll" in script
    assert "SUSPEND_SCHEDULED" in windows

    probe = idle_probe_command("Ubuntu Linux")
    assert "CC_IDLE_SAFE" in probe
    assert "systemd-inhibit" in probe
    assert "docker" in probe
    with pytest.raises(ValueError, match="unsupported"):
        idle_probe_command("Windows")


def test_changing_wake_settings_disables_unattended_sleep(monkeypatch, tmp_path):
    server = _server(monkeypatch, tmp_path)
    target = _device(server)
    relay = _device(server, platform="windows")
    config = {
        "relay_device_id": relay,
        "mac_address": "02:11:22:33:44:55",
        "broadcast_address": "192.168.1.255",
    }
    server.db.upsert_wake_config("owner-one", target, **config)
    server.db.mark_online(
        target,
        ip=None,
        agent_version="1",
        capabilities={},
        agent_protocol_version="1",
    )
    server.db.note_sleep_requested(target, "owner-one")
    server.db.mark_offline(target)
    server.db.note_wake_packet(target, "owner-one")
    server.db.mark_online(
        target,
        ip=None,
        agent_version="1",
        capabilities={},
        agent_protocol_version="1",
    )
    assert server.db.power_policy("owner-one", target)["wake_verified_at"] is not None
    server.db.set_power_policy(
        "owner-one",
        target,
        "owner-one",
        enabled=True,
        idle_minutes=30,
    )
    # Re-saving the same configuration does not invalidate the verified path.
    server.db.upsert_wake_config("owner-one", target, **config)
    assert server.db.power_policy("owner-one", target)["auto_suspend_enabled"]

    server.db.upsert_wake_config(
        "owner-one", target, **{**config, "mac_address": "02:11:22:33:44:56"}
    )
    policy = server.db.power_policy("owner-one", target)
    assert not policy["auto_suspend_enabled"]
    assert policy["wake_verified_at"] is None

    server.db.set_power_policy(
        "owner-one",
        target,
        "owner-one",
        enabled=True,
        idle_minutes=30,
    )
    assert server.db.delete_wake_config("owner-one", target)
    assert not server.db.power_policy("owner-one", target)["auto_suspend_enabled"]


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_power_transition_clears_previous_wake_attempt(monkeypatch, tmp_path, platform):
    server = _server(monkeypatch, tmp_path)
    device = _device(server, platform=platform)
    server.db.note_wake_packet(device)
    server.db.mark_online(
        device,
        ip=None,
        agent_version="1",
        capabilities={},
        agent_protocol_version="1",
    )
    server.db.note_sleep_requested(device, "owner-one")
    assert (
        server.db.power_policy("owner-one", device)["transition_state"] == "suspending"
    )
    server.db.mark_offline(device)
    server.db.mark_online(
        device,
        ip=None,
        agent_version="1",
        capabilities={},
        agent_protocol_version="1",
    )
    assert server.db.power_policy("owner-one", device)["wake_verified_at"] is None
    assert server.db.power_policy("owner-one", device)["transition_state"] is None


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_heartbeat_consumes_current_wake_attempt(monkeypatch, tmp_path, platform):
    server = _server(monkeypatch, tmp_path)
    device = _device(server, platform=platform)
    server.db.mark_online(
        device,
        ip=None,
        agent_version="1",
        capabilities={},
        agent_protocol_version="1",
    )
    server.db.note_sleep_requested(device, "owner-one")
    server.db.mark_offline(device)
    server.db.note_wake_packet(device)
    assert server.db.power_policy("owner-one", device)["transition_state"] == "waking"
    server.db.heartbeat(device)
    verified = server.db.power_policy("owner-one", device)["wake_verified_at"]
    assert verified is not None
    assert server.db.power_policy("owner-one", device)["transition_state"] is None
    server.db.mark_offline(device)
    server.db.heartbeat(device)
    assert server.db.power_policy("owner-one", device)["wake_verified_at"] == verified
