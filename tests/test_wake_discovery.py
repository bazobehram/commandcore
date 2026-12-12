"""Network discovery is read-only, tenant-scoped and never authorizes sleep."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from commandcore_server.models import Principal
from commandcore_server.wake_discovery import (
    matching_paths,
    network_probe_command,
    parse_interfaces,
)
from test_device_wake import _device, _server


def snapshot(ip: str, mac: str, prefix: int = 24, iface: str = "enp0s3") -> str:
    return "CC_NETWORK_V1:" + json.dumps(
        {"interfaces": [{"ip": ip, "prefix": prefix, "mac": mac, "iface": iface}]}
    )


def manager(main, subject: str, *device_ids: str) -> None:
    for device_id in device_ids:
        with main.db.lock, main.db.conn:
            main.db.conn.execute(
                "INSERT INTO device_managers(device_id,subject) VALUES(?,?)",
                (device_id, subject),
            )
        main.db.upsert_device_grant(
            "owner-one", device_id, subject, "STANDARD", "owner-one"
        )


def async_mock_agents(monkeypatch, main, target: str, relays: dict[str, str]):
    online = [target] + list(relays)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=online)
    )

    def result_for(kwargs):
        device_id = kwargs["device"]["id"]
        if device_id == target:
            raw = snapshot("192.168.8.25", "02:11:22:33:44:55")
        else:
            raw = relays[device_id]
        return SimpleNamespace(status="ok", exit_code=0, stdout=raw)

    async def dispatch(**kwargs):
        assert kwargs["tool"] == "shell.exec"
        assert kwargs["arguments"]["command"].startswith(("python3 ", "powershell "))
        return result_for(kwargs)

    mock = AsyncMock(side_effect=dispatch)
    monkeypatch.setattr(main.agents, "dispatch", mock)
    return mock


def test_parse_network_snapshot_and_no_network_scanning():
    iface = parse_interfaces(snapshot("192.168.8.25", "02:11:22:33:44:55"))
    assert iface == [
        {
            "mac_address": "02:11:22:33:44:55",
            "ip_address": "192.168.8.25",
            "network": "192.168.8.0/24",
            "broadcast_address": "192.168.8.255",
            "medium": "ethernet",
        }
    ]
    assert parse_interfaces(snapshot("8.8.8.8", "02:11:22:33:44:55")) == []
    assert (
        parse_interfaces(snapshot("192.168.8.25", "02:11:22:33:44:55", iface="veth123"))
        == []
    )
    assert parse_interfaces(snapshot("192.168.8.25", "01:11:22:33:44:55")) == []
    assert (
        parse_interfaces(snapshot("192.168.8.25", "02:11:22:33:44:55", prefix=31)) == []
    )
    with pytest.raises(ValueError):
        parse_interfaces("this is not network metadata")
    with pytest.raises(TypeError):
        parse_interfaces("CC_NETWORK_V1:[]")


def test_relay_network_match_requires_same_subnet_and_distinct_nic():
    target = parse_interfaces(snapshot("192.168.8.25", "02:11:22:33:44:55"))
    good = parse_interfaces(snapshot("192.168.8.99", "02:aa:bb:cc:dd:ee"))
    wrong = parse_interfaces(snapshot("192.168.9.99", "02:aa:bb:cc:dd:ee"))
    assert matching_paths(target, good)[0]["broadcast_address"] == "192.168.8.255"
    assert matching_paths(target, wrong) == []
    assert matching_paths(target, target) == []


def test_wifi_relay_can_wake_ethernet_target_not_wifi_target():
    target = parse_interfaces(snapshot("192.168.8.25", "02:11:22:33:44:55"))
    wifi = parse_interfaces(
        snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee", iface="wlp9s0")
    )
    assert wifi[0]["medium"] == "wifi"
    assert len(matching_paths(target, wifi)) == 1
    assert matching_paths(wifi, target) == []


def test_probe_commands_have_no_suspend_or_wake_packet_calls():
    for platform in ("Linux", "Windows"):
        cmd = network_probe_command(platform)
        assert "suspend" not in cmd.lower()
        assert "wol_sent" not in cmd.lower()
        assert "sendto(" not in cmd.lower()
    with pytest.raises(ValueError):
        network_probe_command("macos")


def test_unambiguous_same_manager_auto_configures_without_verified_wake(
    monkeypatch, tmp_path
):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "user-one", target, relay)
    calls = async_mock_agents(
        monkeypatch,
        main,
        target,
        {relay: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee")},
    )
    principal = Principal(
        "user-one", auth_kind="oauth2", scopes=("commandcore:standard",)
    )
    result = asyncio.run(main.tools.discover_wake(principal, target))
    assert result["status"] == "configured_unverified"
    assert result["wake_config"]["relay_device_id"] == relay
    assert (
        main.db.get_wake_config("owner-one", target)["mac_address"]
        == "02:11:22:33:44:55"
    )
    assert main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False
    assert main.db.power_policy("owner-one", target)["wake_verified_at"] is None
    assert calls.await_count == 2
    again = asyncio.run(main.tools.discover_wake(principal, target))
    assert again["status"] == "already_configured"
    assert calls.await_count == 2


def test_multi_relay_remains_manual_and_cannot_enable_auto_sleep(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    r1 = _device(main)
    r2 = _device(main)
    manager(main, "user-one", target, r1, r2)
    async_mock_agents(
        monkeypatch,
        main,
        target,
        {
            r1: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee"),
            r2: snapshot("192.168.8.34", "02:ff:ee:cc:bb:aa"),
        },
    )
    result = asyncio.run(
        main.tools.discover_wake(
            Principal("user-one", auth_kind="oauth2", scopes=("commandcore:standard",)),
            target,
        )
    )
    assert result["status"] == "ambiguous_relay"
    assert len(result["candidates"]) == 2
    assert main.db.get_wake_config("owner-one", target) is None


def test_same_rfc1918_subnet_but_different_managers_never_pair(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    other = _device(main)
    manager(main, "user-one", target)
    manager(main, "user-two", other)
    calls = async_mock_agents(
        monkeypatch,
        main,
        target,
        {other: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee")},
    )
    result = asyncio.run(
        main.tools.discover_wake(
            Principal("user-one", auth_kind="oauth2", scopes=("commandcore:standard",)),
            target,
        )
    )
    assert result["status"] == "no_authorized_online_relay"
    assert main.db.get_wake_config("owner-one", target) is None
    calls.assert_not_awaited() if not calls.await_count else None
    assert calls.await_count == 1  # target-only read, no cross-user relay probe


def test_user_without_management_cannot_discover_even_with_grant(monkeypatch, tmp_path):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    main.db.upsert_device_grant("owner-one", target, "reader", "STANDARD", "owner-one")
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    with pytest.raises(ToolError):
        asyncio.run(
            main.tools.discover_wake(Principal("reader", auth_kind="oauth2"), target)
        )
    dispatch.assert_not_awaited()


def test_auto_discovery_background_only_mutates_wake_config(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "user-one", target, relay)
    async_mock_agents(
        monkeypatch,
        main,
        target,
        {relay: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee")},
    )
    main.db.mark_online(
        target, ip=None, agent_version="1", capabilities={}, agent_protocol_version="1"
    )
    main.db.mark_online(
        relay, ip=None, agent_version="1", capabilities={}, agent_protocol_version="1"
    )
    assert main.db.discovery_candidates()
    asyncio.run(main.tools.auto_discover_wake_tick())
    config = main.db.get_wake_config("owner-one", target)
    assert config and config["relay_device_id"] == relay
    assert main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False
    assert main.db.wake_discovery("owner-one", target)["source"] == "automatic"
    assert main.db.discovery_candidates() == [] or all(
        r["target_id"] != target for r in main.db.discovery_candidates()
    )


def test_no_discovery_of_offline_target(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "user-one", target, relay)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[relay])
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.discover_wake(
            Principal("user-one", auth_kind="oauth2", scopes=("commandcore:standard",)),
            target,
        )
    )
    assert result["status"] == "device_offline"
    dispatch.assert_not_awaited()


def test_http_discovery_requires_auth_and_manager(monkeypatch, tmp_path):
    from commandcore_server.security import issue_panel_session
    from fastapi.testclient import TestClient

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "owner-panel", target, relay)
    async_mock_agents(
        monkeypatch,
        main,
        target,
        {relay: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee")},
    )
    with TestClient(main.app) as client:
        url = f"/api/devices/{target}/wake-discover"
        assert client.post(url).status_code in (401, 403)
        panel_cookie = main.settings.panel_cookie_name
        cookie = issue_panel_session(
            secret=main.settings.session_secret,
            subject="owner-panel",
            ttl_seconds=900,
            scopes=(),
            auth_kind="oauth2-panel",
        )
        client.cookies.set(panel_cookie, cookie)
        headers = {
            "Origin": "https://wake.commandcore.test",
            "Sec-Fetch-Site": "same-origin",
        }
        response = client.post(url, headers=headers, json={})
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "configured_unverified"
        assert (
            client.post(
                url,
                headers={
                    "Origin": "https://bad.example",
                    "Sec-Fetch-Site": "cross-site",
                },
                json={},
            ).status_code
            == 403
        )
        assert (
            main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False
        )


def test_mcp_tool_discovery_enforces_scope_and_manager(monkeypatch, tmp_path):
    from commandcore_server.tools import ToolError

    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "user-one", target, relay)
    async_mock_agents(
        monkeypatch,
        main,
        target,
        {relay: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee")},
    )
    restricted = Principal("user-one", auth_kind="oauth2", scopes=("commandcore:read",))
    with pytest.raises(ToolError):
        asyncio.run(
            main.tools.call(restricted, "devices.discover_wake", {"device_id": target})
        )
    authorized = Principal(
        "user-one", auth_kind="oauth2", scopes=("commandcore:standard",)
    )
    result = asyncio.run(
        main.tools.call(authorized, "devices.discover_wake", {"device_id": target})
    )
    assert result["status"] == "configured_unverified"
    assert result["wake_verified"] is False


def test_manual_wake_config_never_overwritten(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "user-one", target, relay)
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:33:44:55:66:77",
        broadcast_address="10.0.0.255",
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.discover_wake(
            Principal("user-one", auth_kind="oauth2", scopes=("commandcore:standard",)),
            target,
        )
    )
    assert result["status"] == "already_configured"
    assert (
        main.db.get_wake_config("owner-one", target)["mac_address"]
        == "02:33:44:55:66:77"
    )
    dispatch.assert_not_awaited()


def test_discovery_atomic_guard_never_overwrites_manual_config(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    main.db.upsert_wake_config(
        "owner-one",
        target,
        relay_device_id=relay,
        mac_address="02:33:44:55:66:77",
        broadcast_address="10.0.0.255",
    )
    with pytest.raises(ValueError, match="wake_already_configured"):
        main.db.upsert_wake_config(
            "owner-one",
            target,
            relay_device_id=relay,
            mac_address="02:11:22:33:44:55",
            broadcast_address="192.168.8.255",
            only_if_unconfigured=True,
        )
    assert (
        main.db.get_wake_config("owner-one", target)["mac_address"]
        == "02:33:44:55:66:77"
    )


def test_wifi_only_target_is_explicitly_unsupported(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    target = _device(main)
    relay = _device(main)
    manager(main, "wifi-user", target, relay)
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=[target, relay])
    )
    dispatch = AsyncMock(
        return_value=SimpleNamespace(
            status="ok",
            exit_code=0,
            stdout=snapshot("192.168.1.25", "02:11:22:33:44:55", iface="wlp9s9"),
        )
    )
    monkeypatch.setattr(main.agents, "dispatch", dispatch)
    result = asyncio.run(
        main.tools.discover_wake(
            Principal(
                "wifi-user", auth_kind="oauth2", scopes=("commandcore:standard",)
            ),
            target,
        )
    )
    assert result["status"] == "unsupported_target"
    assert dispatch.await_count == 1
    assert main.db.get_wake_config("owner-one", target) is None
    assert main.db.power_policy("owner-one", target)["auto_suspend_enabled"] is False


def test_background_discovers_multiple_managers_per_tick(monkeypatch, tmp_path):
    main = _server(monkeypatch, tmp_path)
    t1, r1, t2, r2 = (_device(main) for _ in range(4))
    manager(main, "user-one", t1, r1)
    manager(main, "user-two", t2, r2)
    network = {
        t1: snapshot("192.168.8.25", "02:11:22:33:44:55"),
        r1: snapshot("192.168.8.33", "02:aa:bb:cc:dd:ee", iface="wlp9s0"),
        t2: snapshot("192.168.9.25", "02:11:22:33:44:66"),
        r2: snapshot("192.168.9.33", "02:aa:bb:cc:dd:ff", iface="wlp9s1"),
    }
    for device_id in network:
        main.db.mark_online(
            device_id,
            ip=None,
            agent_version="1",
            capabilities={},
            agent_protocol_version="1",
        )
    monkeypatch.setattr(
        main.agents, "online_device_ids", AsyncMock(return_value=list(network))
    )

    async def dispatch(**kwargs):
        return SimpleNamespace(
            status="ok", exit_code=0, stdout=network[kwargs["device"]["id"]]
        )

    monkeypatch.setattr(main.agents, "dispatch", AsyncMock(side_effect=dispatch))
    assert len(main.db.discovery_candidates(limit=8)) == 4
    asyncio.run(main.tools.auto_discover_wake_tick())
    assert main.db.get_wake_config("owner-one", t1)["relay_device_id"] == r1
    assert main.db.get_wake_config("owner-one", t2)["relay_device_id"] == r2
    assert main.db.get_wake_config("owner-one", r1) is None
    assert main.db.get_wake_config("owner-one", r2) is None
    assert main.db.power_policy("owner-one", t1)["auto_suspend_enabled"] is False
    assert main.db.power_policy("owner-one", t2)["auto_suspend_enabled"] is False
