"""Owner-only Wake-on-LAN setup, relay authorization, and packet delivery tests."""

from __future__ import annotations

import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from commandcore_server.wake import (
    normalize_broadcast,
    normalize_mac,
    wake_command,
)
from fastapi.testclient import TestClient

TOKEN = "wake-test-bootstrap-token-01234567890123456789"
AUTH = {"Authorization": f"Bearer {TOKEN}", "Origin": "https://wake.commandcore.test"}


def _server(monkeypatch, tmp_path):
    monkeypatch.setenv("COMMANDCORE_DB", str(tmp_path / "wake-test.sqlite3"))
    monkeypatch.setenv("COMMANDCORE_API_TOKEN", TOKEN)
    monkeypatch.setenv(
        "COMMANDCORE_SESSION_SECRET", "wake-test-session-secret-0123456789"
    )
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED", "true")
    monkeypatch.setenv("COMMANDCORE_BOOTSTRAP_SUBJECT", "owner-one")
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BASE_URL", "https://wake.commandcore.test")
    monkeypatch.setenv("COMMANDCORE_OAUTH_ENABLED", "false")
    monkeypatch.setenv("COMMANDCORE_PRIVATE_OWNER_SUBJECT", "")
    import commandcore_server.config as cfg

    importlib.reload(cfg)
    from commandcore_server import main

    return importlib.reload(main)


def _device(main, owner="owner-one", platform="linux", profile="STANDARD"):
    dev = main.db.register_device(
        owner_id=owner,
        display_name=f"{platform}-device",
        hostname="devhost",
        platform=platform,
        architecture="x86_64",
        agent_version="1.0",
        agent_protocol_version="1",
        public_key_b64="A" * 44,
        capabilities={"shell": True, "local_max_permission_profile": "STANDARD"},
        auto_approve=True,
    )["device_id"]
    main.db.conn.execute(
        "UPDATE devices SET permission_profile=? WHERE id=?", (profile, dev)
    )
    main.db.conn.commit()
    return dev


def _config(relay):
    return {
        "mac_address": "02-11-22-33-44-55",
        "broadcast_address": "192.168.1.255",
        "relay_device_id": relay,
    }


def test_wake_input_validation_and_commands():
    assert normalize_mac("02-11-22-33-44-55") == "02:11:22:33:44:55"
    assert normalize_broadcast("192.168.1.255") == "192.168.1.255"
    linux = wake_command(
        platform="linux",
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    windows = wake_command(
        platform="windows",
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    assert "sendto" in linux and "021122334455" in linux
    assert "UdpClient" in windows and "192.168.1.255" in windows
    for bad in [
        "",
        "ff:ff:ff:ff:ff:ff",
        "01:00:00:00:00:00",
        "00:11:22;rm -rf /",
        "zz:11:22:33:44:55",
    ]:
        with pytest.raises(ValueError):
            normalize_mac(bad)
    for bad in [
        "8.8.8.8",
        "127.0.0.1",
        "192.168.1.100",
        "192.168.1.255;rm -rf /",
        "example.com",
    ]:
        with pytest.raises(ValueError):
            normalize_broadcast(bad)


def test_owner_scoped_config_and_offline_wake(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, platform="windows")
    foreign = _device(main, owner="owner-two")
    with TestClient(main.app) as client:
        assert (
            client.put(
                f"/api/devices/{target}/wake-config",
                headers=AUTH,
                json=_config(foreign),
            ).status_code
            == 404
        )
        assert (
            client.put(
                f"/api/devices/{foreign}/wake-config", headers=AUTH, json=_config(relay)
            ).status_code
            == 404
        )
        assert (
            client.put(
                f"/api/devices/{target}/wake-config", headers=AUTH, json=_config(target)
            ).status_code
            == 400
        )
        bad = _config(relay)
        bad["broadcast_address"] = "8.8.8.8"
        assert (
            client.put(
                f"/api/devices/{target}/wake-config", headers=AUTH, json=bad
            ).status_code
            == 400
        )
        saved = client.put(
            f"/api/devices/{target}/wake-config", headers=AUTH, json=_config(relay)
        )
        assert saved.status_code == 200, saved.text
        assert saved.json()["wake_config"]["mac_address"] == "02:11:22:33:44:55"
        assert main.db.get_wake_config("owner-two", target) is None
        listed = client.get("/api/devices", headers=AUTH)
        assert listed.status_code == 200
        assert any(
            d["id"] == target and d["wake_config"] for d in listed.json()["devices"]
        )
        assert (
            client.post(f"/api/devices/{target}/wake", headers=AUTH).status_code == 409
        )  # relay is offline

        monkeypatch.setattr(
            main.agents, "online_device_ids", AsyncMock(return_value=[relay])
        )
        call = AsyncMock(
            return_value=SimpleNamespace(status="ok", exit_code=0, stdout="WOL_SENT")
        )
        monkeypatch.setattr(main.agents, "dispatch", call)
        sent = client.post(f"/api/devices/{target}/wake", headers=AUTH)
        assert sent.status_code == 200, sent.text
        assert sent.json()["state"] == "wake_packet_sent"
        kwargs = call.await_args.kwargs
        assert kwargs["tool"] == "shell.exec"
        assert kwargs["device"]["id"] == relay
        assert kwargs["device"]["permission_profile"] == "STANDARD"
        assert "UdpClient" in kwargs["arguments"]["command"]

        monkeypatch.setattr(
            main.agents, "online_device_ids", AsyncMock(return_value=[relay, target])
        )
        assert (
            client.post(f"/api/devices/{target}/wake", headers=AUTH).status_code == 409
        )
        assert call.await_count == 1

        assert (
            client.delete(
                f"/api/devices/{target}/wake-config", headers=AUTH
            ).status_code
            == 200
        )
        assert main.db.get_wake_config("owner-one", target) is None


def test_wake_denied_without_agent_execution(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, profile="READ_ONLY")
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    call = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", call)
    with TestClient(main.app) as client:
        response = client.post(f"/api/devices/{target}/wake", headers=AUTH)
        assert response.status_code == 403, response.text
        call.assert_not_awaited()


def test_anonymous_wake_request_denied(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    with TestClient(main.app) as client:
        assert client.post(f"/api/devices/{target}/wake").status_code in {401, 403}
        assert client.put(
            f"/api/devices/{target}/wake-config",
            json={"mac_address": "02:11:22:33:44:55", "relay_device_id": "x"},
        ).status_code in {401, 403}


def test_mcp_metadata_owner_only(monkeypatch, tmp_path):
    from commandcore_server.models import Principal

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, platform="windows")
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    main.db.upsert_device_grant(
        "owner-one", target, "delegated-reader", "READ_ONLY", "owner-one"
    )
    owner = Principal("owner-one", auth_kind="bootstrap-bearer")
    guest = Principal("delegated-reader", auth_kind="bootstrap-bearer")
    own = asyncio.run(main.tools.call(owner, "devices.list", {}))
    delegated = asyncio.run(main.tools.call(guest, "devices.list", {}))
    assert (
        next(d for d in own["devices"] if d["id"] == target)["wake_config"][
            "mac_address"
        ]
        == "02:11:22:33:44:55"
    )
    assert "wake_config" not in next(
        d for d in delegated["devices"] if d["id"] == target
    )
    selected = asyncio.run(
        main.tools.call(owner, "devices.info", {"device_id": target})
    )
    assert selected["device"]["wake_config"]["relay_device_id"] == relay
    selected_guest = asyncio.run(
        main.tools.call(guest, "devices.info", {"device_id": target})
    )
    assert "wake_config" not in selected_guest["device"]


def test_relay_failure_never_claims_wake_success(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, platform="windows")
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    monkeypatch.setattr(
        main.agents,
        "dispatch",
        AsyncMock(return_value=SimpleNamespace(status="error", exit_code=1, stdout="")),
    )
    with TestClient(main.app) as client:
        assert (
            client.post(f"/api/devices/{target}/wake", headers=AUTH).status_code == 502
        )


def test_better_auth_panel_manager_can_configure_and_wake(monkeypatch, tmp_path):
    """Actual production uses device_managers, not direct registry owner IDs."""
    from commandcore_server.security import issue_panel_session

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, platform="windows")
    actor = "panel-manager-one"
    for device_id in (target, relay):
        with main.db.lock, main.db.conn:
            main.db.conn.execute(
                "INSERT INTO device_managers(device_id,subject) VALUES(?,?)",
                (device_id, actor),
            )
        main.db.upsert_device_grant(
            "owner-one", device_id, actor, "STANDARD", "owner-one"
        )
    token = issue_panel_session(
        secret=main.settings.session_secret,
        subject=actor,
        ttl_seconds=900,
        scopes=(),
        auth_kind="oauth2-panel",
    )
    cookie = main.settings.panel_cookie_name
    origin_headers = {
        "Origin": "https://wake.commandcore.test",
        "Sec-Fetch-Site": "same-origin",
    }
    with TestClient(main.app) as client:
        client.cookies.set(cookie, token)
        # The Better Auth panel does not require external MCP admin scopes.
        response = client.put(
            f"/api/devices/{target}/wake-config",
            headers=origin_headers,
            json=_config(relay),
        )
        assert response.status_code == 200, response.text
        managed = client.get("/api/managed-devices")
        assert managed.status_code == 200, managed.text
        assert (
            next(d for d in managed.json()["devices"] if d["id"] == target)[
                "wake_config"
            ]["relay_device_id"]
            == relay
        )
        listed = client.get("/api/devices")
        assert (
            next(d for d in listed.json()["devices"] if d["id"] == target)[
                "wake_config"
            ]["relay_device_id"]
            == relay
        )
        monkeypatch.setattr(
            main.agents, "online_device_ids", AsyncMock(return_value=[relay])
        )
        dispatch = AsyncMock(
            return_value=SimpleNamespace(status="ok", exit_code=0, stdout="WOL_SENT")
        )
        monkeypatch.setattr(main.agents, "dispatch", dispatch)
        result = client.post(f"/api/devices/{target}/wake", headers=origin_headers)
        assert result.status_code == 200, result.text
        assert dispatch.await_args.kwargs["owner_id"] == actor
        assert dispatch.await_args.kwargs["device"]["permission_profile"] == "STANDARD"
        # CSRF controls still block cross-origin browser requests.
        assert (
            client.post(
                f"/api/devices/{target}/wake",
                headers={
                    "Origin": "https://evil.example",
                    "Sec-Fetch-Site": "cross-site",
                },
            ).status_code
            == 403
        )
        assert dispatch.await_count == 1
        # Other signed-in panel users are not managers.
        other = issue_panel_session(
            secret=main.settings.session_secret,
            subject="panel-stranger",
            ttl_seconds=900,
            scopes=(),
            auth_kind="oauth2-panel",
        )
        client.cookies.set(cookie, other)
        assert (
            client.post(
                f"/api/devices/{target}/wake", headers=origin_headers
            ).status_code
            == 404
        )
        assert dispatch.await_count == 1


def test_panel_manager_cannot_wake_without_relay_grant(monkeypatch, tmp_path):
    from commandcore_server.security import issue_panel_session

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main, platform="windows")
    actor = "manager-without-grant"
    for device_id in (target, relay):
        with main.db.lock, main.db.conn:
            main.db.conn.execute(
                "INSERT INTO device_managers(device_id,subject) VALUES(?,?)",
                (device_id, actor),
            )
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:11:22:33:44:55",
        broadcast_address="192.168.1.255",
    )
    cookie = issue_panel_session(
        secret=main.settings.session_secret,
        subject=actor,
        ttl_seconds=900,
        scopes=(),
        auth_kind="oauth2-panel",
    )
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    with TestClient(main.app) as client:
        client.cookies.set(main.settings.panel_cookie_name, cookie)
        result = client.post(
            f"/api/devices/{target}/wake",
            headers={
                "Origin": "https://wake.commandcore.test",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert result.status_code == 403, result.text
        dispatch.assert_not_awaited()
