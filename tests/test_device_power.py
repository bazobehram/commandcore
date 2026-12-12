"""Production power management state, authorization and wake safety."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from commandcore_server.models import Principal
from commandcore_server.power import idle_probe_command, suspend_command
from fastapi.testclient import TestClient
from test_device_wake import AUTH, _device, _server


def _full_device(main, owner="owner-one", platform="linux"):
    ident = _device(main, owner=owner, platform=platform, profile="FULL_CONTROL")
    main.db.conn.execute(
        "UPDATE devices SET capabilities_json=? WHERE id=?",
        (
            json.dumps(
                {
                    "local_max_permission_profile": "FULL_CONTROL",
                    "privileged_helper": True,
                }
            ),
            ident,
        ),
    )
    main.db.conn.commit()
    return ident


def _registered_pair(main):
    target = _full_device(main)
    relay = _device(main, platform="windows")
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    main.db.mark_online(
        target,
        ip="10.0.0.10",
        agent_version="1",
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
        },
        agent_protocol_version="1",
    )
    return target, relay


def test_unplanned_disconnect_never_claims_suspend(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _full_device(main)
    main.db.mark_online(
        target, ip=None, agent_version="1", capabilities={}, agent_protocol_version="1"
    )
    main.db.mark_offline(target)
    assert main.db.get_device(target)["status"] == "offline"


def test_planned_suspend_and_wake_transition(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, _relay = _registered_pair(main)
    assert main.db.get_device(target)["status"] == "online"
    main.db.note_sleep_requested(target, "owner-one")
    assert main.db.get_device(target)["status"] == "online"
    main.db.mark_offline(target)
    assert main.db.get_device(target)["status"] == "suspended"
    main.db.note_wake_packet(target)
    main.db.mark_online(
        target,
        ip="10.0.0.10",
        agent_version="1",
        capabilities={"local_max_permission_profile": "FULL_CONTROL"},
        agent_protocol_version="1",
    )
    assert main.db.get_device(target)["status"] == "online"
    assert main.db.power_policy("owner-one", target)["wake_verified_at"] is not None
    assert main.db.power_policy("owner-two", target)["wake_verified_at"] is None


def test_mcp_wake_works_while_target_offline(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.note_sleep_requested(target, "owner-one")
    main.db.mark_offline(target)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(status="ok", exit_code=0, stdout="WOL_SENT")
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.call(Principal("owner-one"), "devices.wake", {"device_id": target})
    )
    assert result["state"] == "wake_packet_sent"
    assert result["online_confirmed"] is False
    assert dispatch.await_args.kwargs["device"]["id"] == relay
    assert dispatch.await_args.kwargs["tool"] == "shell.exec"


def test_suspend_requires_full_control_and_relay(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    with TestClient(main.app) as client:
        result = client.post(
            f"/api/devices/{target}/suspend",
            headers=AUTH,
            json={"confirm": True, "dry_run": True},
        )
        assert result.status_code == 200, result.text
        assert result.json()["state"] == "dry_run"
        assert main.db.get_device(target)["status"] == "online"
        assert client.post(
            f"/api/devices/{target}/suspend", json={"confirm": True}
        ).status_code in (401, 403)

    # A pending job prevents real sleep; no Agent call is made.
    main.db.conn.execute(
        "INSERT INTO jobs(execution_id,owner_id,device_id,tool,status,created_at) VALUES(?,?,?,?,?,?)",
        ("running-job", "owner-one", target, "shell.exec", "running", 0),
    )
    main.db.conn.commit()
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    with TestClient(main.app) as client:
        response = client.post(
            f"/api/devices/{target}/suspend", headers=AUTH, json={"confirm": True}
        )
        assert response.status_code == 409, response.text
    dispatch.assert_not_awaited()


def test_manual_suspend_command_scheduled_not_executed_by_tests(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(
            status="ok", exit_code=0, stdout="SUSPEND_SCHEDULED"
        )
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.call(
            Principal("owner-one"),
            "devices.suspend",
            {"device_id": target, "confirm": True},
        )
    )
    assert result["state"] == "suspend_scheduled"
    assert dispatch.await_args.kwargs["tool"] == "shell.exec"
    assert "systemctl suspend" in dispatch.await_args.kwargs["arguments"]["command"]
    main.db.mark_offline(target)
    assert main.db.get_device(target)["status"] == "suspended"


def test_automatic_sleep_fail_closed_until_observed_wake(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, _relay = _registered_pair(main)
    with TestClient(main.app) as client:
        enable = client.put(
            f"/api/devices/{target}/power-policy",
            headers=AUTH,
            json={"enabled": True, "idle_minutes": 30, "confirm": True},
        )
        assert enable.status_code == 409, enable.text
        assert (
            main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False
        )
        disabled = client.put(
            f"/api/devices/{target}/power-policy",
            headers=AUTH,
            json={"enabled": False, "idle_minutes": 60},
        )
        assert disabled.status_code == 200, disabled.text
        assert disabled.json()["power_policy"]["idle_minutes"] == 60

    main.db.note_sleep_requested(target, "owner-one")
    main.db.mark_offline(target)
    main.db.note_wake_packet(target)
    main.db.mark_online(
        target,
        ip="10.0.0.10",
        agent_version="1",
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
        },
        agent_protocol_version="1",
    )
    with TestClient(main.app) as client:
        enable = client.put(
            f"/api/devices/{target}/power-policy",
            headers=AUTH,
            json={"enabled": True, "idle_minutes": 30, "confirm": True},
        )
        assert enable.status_code == 200, enable.text
        assert enable.json()["power_policy"]["auto_suspend_enabled"] is True


def test_platform_and_readiness_guards():
    assert "SUSPEND_SCHEDULED" in suspend_command("linux")
    assert "SetSuspendState" not in suspend_command(
        "windows"
    )  # encoded, not injectable
    assert "EncodedCommand" in suspend_command("windows")
    with pytest.raises(ValueError):
        suspend_command("macos")
    with pytest.raises(ValueError):
        idle_probe_command("windows")
    # Readiness is only a probe, NEVER a suspend action.
    command = idle_probe_command("linux")
    assert "CC_IDLE_SAFE" in command
    assert "systemctl suspend" not in command


def test_mcp_command_requests_wake_but_does_not_execute_offline(monkeypatch, tmp_path):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.note_sleep_requested(target, "owner-one")
    main.db.mark_offline(target)
    assert main.db.get_device(target)["status"] == "suspended"

    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(status="ok", exit_code=0, stdout="WOL_SENT")
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    with pytest.raises(ToolError) as exc:
        asyncio.run(
            main.tools.call(
                Principal("owner-one"), "system.info", {"device_id": target}
            )
        )
    assert exc.value.code == "device_waking"
    assert dispatch.await_count == 1
    assert dispatch.await_args.kwargs["device"]["id"] == relay
    assert dispatch.await_args.kwargs["tool"] == "shell.exec"


def test_automatic_sleep_disabled_by_default(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    assert main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False
    assert main.db.enabled_power_policies() == []
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    asyncio.run(main.tools.auto_sleep_tick())
    dispatch.assert_not_awaited()


def test_work_on_suspended_device_sends_wake_without_running_original_command(
    monkeypatch, tmp_path
):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.note_sleep_requested(target, "owner-one")
    main.db.mark_offline(target)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(status="ok", exit_code=0, stdout="WOL_SENT")
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    with pytest.raises(ToolError) as failure:
        asyncio.run(
            main.tools.call(
                Principal("owner-one"),
                "fs.read",
                {"device_id": target, "path": "/tmp/work"},
            )
        )
    assert failure.value.code == "device_waking"
    assert "not executed" in failure.value.message
    assert dispatch.await_count == 1
    assert dispatch.await_args.kwargs["tool"] == "shell.exec"
    assert "WOL_SENT" in dispatch.await_args.kwargs["arguments"]["command"]


def test_opt_in_policy_never_sleeps_before_full_idle_interval(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.set_power_policy(
        "owner-one", target, "owner-one", enabled=True, idle_minutes=30
    )
    policies = main.db.enabled_power_policies()
    assert any(p["device_id"] == target and p["updated_at"] for p in policies)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    asyncio.run(main.tools.auto_sleep_tick())
    dispatch.assert_not_awaited()
    assert main.db.get_device(target)["status"] == "online"


def test_scheduled_sleep_rejects_early_wake_and_work(monkeypatch, tmp_path):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.note_sleep_requested(target, "owner-one")
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    for name, args in [
        ("devices.wake", {}),
        ("devices.suspend", {"confirm": True}),
        ("system.info", {}),
    ]:
        with pytest.raises(ToolError) as error:
            asyncio.run(
                main.tools.call(
                    Principal("owner-one"), name, {"device_id": target, **args}
                )
            )
        assert error.value.code == "device_suspending"
    dispatch.assert_not_awaited()


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_guarded_suspend_prepares_recovery_in_same_dispatch(
    monkeypatch, tmp_path, platform
):
    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    main.db.conn.execute("UPDATE devices SET platform=? WHERE id=?", (platform, target))
    main.db.conn.commit()
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(
            status="ok", exit_code=0, stdout="SUSPEND_SCHEDULED"
        )
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.call(
            Principal("owner-one"),
            "devices.suspend",
            {
                "device_id": target,
                "confirm": True,
                "recovery_seconds": 180,
            },
        )
    )
    assert result["state"] == "suspend_scheduled"
    assert result["recovery_deadline_at"] > 0
    assert dispatch.await_count == 1
    assert (
        main.db.power_policy("owner-one", target)["recovery_deadline_at"]
        == result["recovery_deadline_at"]
    )


def test_recovery_timer_unavailable_does_not_record_sleep(monkeypatch, tmp_path):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target, relay = _registered_pair(main)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    monkeypatch.setattr(
        main.agents,
        "dispatch",
        AsyncMock(
            return_value=SimpleNamespace(
                status="ok",
                exit_code=73,
                stdout="RECOVERY_UNAVAILABLE",
            )
        ),
    )
    with pytest.raises(ToolError) as exc:
        asyncio.run(
            main.tools.call(
                Principal("owner-one"),
                "devices.suspend",
                {
                    "device_id": target,
                    "confirm": True,
                    "recovery_seconds": 180,
                },
            )
        )
    assert exc.value.code == "recovery_timer_unavailable"
    assert main.db.power_policy("owner-one", target)["recovery_deadline_at"] is None
    assert main.db.power_policy("owner-one", target)["transition_state"] is None
