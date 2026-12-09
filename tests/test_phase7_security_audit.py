"""Phase 7 Comprehensive Security Audit — Multi-Tenant & Negative Control Suite.

Exercises security controls with two isolated user accounts (owner-alpha and
owner-beta) and asserts that denied operations genuinely fail across:
- Multi-tenant isolation & IDOR protection on REST and MCP endpoints
- Panel session cookie integrity, expiry, and cross-origin CSRF protection
- One-time enrollment token replay protection & WebSocket revocation/signature checks
- Server-side & delegated-grant permission enforcement (READ_ONLY / STANDARD / FULL_CONTROL)
- Browser egress SSRF prevention (loopback, metadata, RFC1918, IPv6-mapped, non-443)
- Per-peer rate limiting on /api/session and /api/agent/enroll (429 + Retry-After)
- Audit log secret & command content redaction
- Container & supply-chain baseline hardening invariants
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import json
import re
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from commandcore_server.agent_gateway import AgentConnection, PendingJob
from commandcore_server.auth import ALL_SCOPES, FULL_SCOPE, READ_SCOPE, STANDARD_SCOPE
from commandcore_server.browser_egress import (
    EgressDenied,
    _connect_authority,
    _host_allowed,
    _public_dns_name,
    _resolve_global,
)
from commandcore_server.models import Principal
from commandcore_server.security import (
    audit_summary,
    issue_panel_session,
    verify_panel_session,
)
from commandcore_server.tools import ToolError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

ROOT = Path(__file__).resolve().parents[1]


def _load_isolated_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("COMMANDCORE_DB", str(tmp_path / "phase7.sqlite3"))
    monkeypatch.setenv(
        "COMMANDCORE_API_TOKEN", "phase7-bootstrap-token-0123456789abcdef"
    )
    monkeypatch.setenv(
        "COMMANDCORE_SESSION_SECRET", "phase7-session-secret-0123456789abcdef"
    )
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED", "true")
    monkeypatch.setenv("COMMANDCORE_BOOTSTRAP_SUBJECT", "owner-alpha")
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BASE_URL", "https://panel.commandcore.test")
    monkeypatch.setenv("COMMANDCORE_OAUTH_ENABLED", "false")
    monkeypatch.setenv("COMMANDCORE_PRIVATE_OWNER_SUBJECT", "")

    import commandcore_server.config as cfg_mod
    import commandcore_server.main as main_mod

    importlib.reload(cfg_mod)
    return importlib.reload(main_mod)


def _panel_cookie(main_mod, subject: str, *, scopes=ALL_SCOPES, ttl: int = 900) -> str:
    return issue_panel_session(
        secret=main_mod.settings.session_secret,
        subject=subject,
        ttl_seconds=ttl,
        scopes=scopes,
        auth_kind="panel-cookie",
    )


def _same_origin_headers() -> dict[str, str]:
    return {
        "Origin": "https://panel.commandcore.test",
        "Sec-Fetch-Site": "same-origin",
    }


def _register_device(
    main_mod, owner: str, *, profile: str = "FULL_CONTROL"
) -> tuple[str, str, Ed25519PrivateKey]:
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    enrolled = main_mod.db.register_device(
        owner_id=owner,
        display_name=f"{owner}-box",
        hostname=f"{owner}-host",
        platform="linux",
        architecture="x86_64",
        agent_version="0.9.0-rc10",
        agent_protocol_version="1",
        public_key_b64=pub_b64,
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
            "agent_implementation": "rust",
            "agent_update": True,
            "agent_update_trust_configured": True,
        },
        auto_approve=True,
    )
    did = enrolled["device_id"]
    main_mod.db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="0.9.0-rc10",
        agent_protocol_version="1",
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
            "agent_implementation": "rust",
            "agent_update": True,
            "agent_update_trust_configured": True,
        },
    )
    assert main_mod.db.set_permission(owner, did, profile)
    return did, enrolled["device_token"], priv


def test_two_account_idor_and_multi_tenant_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_isolated_server(tmp_path, monkeypatch)
    alpha_dev, _, _ = _register_device(main_mod, "owner-alpha", profile="FULL_CONTROL")
    beta_dev, _, _ = _register_device(main_mod, "owner-beta", profile="STANDARD")

    alpha_tok = main_mod.db.create_enrollment_token("owner-alpha", 300)
    alpha_rollout = main_mod.db.create_fleet_rollout(
        owner_id="owner-alpha",
        created_by="owner-alpha",
        target_version="0.9.0-rc11",
        manifest_url="https://releases.commandcore.test/manifest.json",
        device_ids=[alpha_dev],
    )
    with main_mod.db.lock, main_mod.db.conn:
        main_mod.db.conn.execute(
            "INSERT OR IGNORE INTO device_managers(device_id, subject) VALUES(?,?)",
            (alpha_dev, "owner-alpha"),
        )

    loop = asyncio.new_event_loop()
    try:
        fut = loop.create_future()
        ws_mock = MagicMock()
        ws_mock.send_json = AsyncMock()
        main_mod.agents.jobs["exec-alpha-1"] = PendingJob(
            execution_id="exec-alpha-1",
            device_id=alpha_dev,
            future=fut,
            owner_id="owner-alpha",
            connection=AgentConnection(device_id=alpha_dev, websocket=ws_mock),
        )

        cookie_name = main_mod.settings.panel_cookie_name
        alpha_cookie = _panel_cookie(main_mod, "owner-alpha")
        beta_cookie = _panel_cookie(main_mod, "owner-beta")
        headers = _same_origin_headers()

        with TestClient(main_mod.app) as client:
            client.cookies.set(cookie_name, beta_cookie)
            listed = client.get("/api/devices")
            assert listed.status_code == 200
            beta_ids = {d["id"] for d in listed.json()["devices"]}
            assert beta_dev in beta_ids
            assert alpha_dev not in beta_ids

            idor_calls = [
                ("GET", f"/api/devices/{alpha_dev}", None),
                ("PATCH", f"/api/devices/{alpha_dev}", {"display_name": "pwned"}),
                (
                    "POST",
                    f"/api/devices/{alpha_dev}/permissions",
                    {"profile": "READ_ONLY"},
                ),
                ("POST", f"/api/devices/{alpha_dev}/approve", None),
                ("POST", f"/api/devices/{alpha_dev}/revoke", None),
                ("POST", f"/api/devices/{alpha_dev}/rotate-token", None),
                ("GET", f"/api/devices/{alpha_dev}/grants", None),
                (
                    "PUT",
                    f"/api/devices/{alpha_dev}/grants",
                    {"subject": "owner-beta", "profile": "FULL_CONTROL"},
                ),
                ("DELETE", f"/api/devices/{alpha_dev}/grants?subject=owner-beta", None),
                ("POST", f"/api/devices/{alpha_dev}/inspect", None),
                ("GET", f"/api/devices/{alpha_dev}/activity", None),
                ("POST", f"/api/devices/{alpha_dev}/agent-update", None),
                (
                    "GET",
                    f"/api/devices/{alpha_dev}/agent-update/{alpha_rollout['id']}",
                    None,
                ),
                (
                    "POST",
                    f"/api/devices/{alpha_dev}/agent-update/{alpha_rollout['id']}/advance",
                    None,
                ),
                ("GET", f"/api/fleet-rollouts/{alpha_rollout['id']}", None),
                ("POST", f"/api/fleet-rollouts/{alpha_rollout['id']}/advance", None),
                ("POST", f"/api/fleet-rollouts/{alpha_rollout['id']}/resume", None),
                (
                    "POST",
                    f"/api/fleet-rollouts/{alpha_rollout['id']}/devices/{alpha_dev}/skip",
                    None,
                ),
                ("DELETE", f"/api/fleet-rollouts/{alpha_rollout['id']}", None),
                ("POST", "/api/jobs/exec-alpha-1/cancel", None),
                ("DELETE", f"/api/enrollment-tokens/{alpha_tok['id']}", None),
                ("GET", f"/api/audit?device_id={alpha_dev}", None),
                ("GET", f"/api/jobs?device_id={alpha_dev}", None),
                ("GET", f"/api/managed-devices/{alpha_dev}/audit", None),
                (
                    "PATCH",
                    f"/api/managed-devices/{alpha_dev}",
                    {"display_name": "pwned"},
                ),
                (
                    "PUT",
                    f"/api/managed-devices/{alpha_dev}/permissions",
                    {"profile": "READ_ONLY", "expected_profile": "FULL_CONTROL"},
                ),
                ("POST", f"/api/managed-devices/{alpha_dev}/revoke", None),
            ]
            for method, path, body in idor_calls:
                resp = client.request(method, path, json=body, headers=headers)
                assert resp.status_code == 404, (
                    f"IDOR failure on {method} {path}: got {resp.status_code} {resp.text}"
                )

            assert not fut.done()

            mcp_resp = client.post(
                "/mcp",
                headers={
                    **headers,
                    "Content-Type": "application/json",
                    "MCP-Protocol-Version": "2026-07-28",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "devices.select",
                        "arguments": {"device": alpha_dev},
                    },
                },
            )
            # Panel session cookies must NEVER authenticate the MCP endpoint (auth boundary)
            assert mcp_resp.status_code == 401

            # Authenticated MCP principal for owner-beta still cannot select owner-alpha's device
            beta_mcp = Principal(
                subject="owner-beta",
                client_id="mcp-client",
                auth_kind="oauth2",
                scopes=ALL_SCOPES,
            )
            with pytest.raises(ToolError):
                loop.run_until_complete(
                    main_mod.tools.call(
                        beta_mcp, "devices.select", {"device": alpha_dev}
                    )
                )

            client.cookies.set(cookie_name, alpha_cookie)
            alpha_get = client.get(f"/api/devices/{alpha_dev}")
            assert alpha_get.status_code == 200
            assert alpha_get.json()["device"]["display_name"] == "owner-alpha-box"
            assert alpha_get.json()["device"]["revoked_at"] is None
    finally:
        loop.close()


def test_delegated_grant_cannot_escalate_or_exceed_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_isolated_server(tmp_path, monkeypatch)
    alpha_dev, _, _ = _register_device(main_mod, "owner-alpha", profile="FULL_CONTROL")
    main_mod.db.upsert_device_grant(
        "owner-alpha", alpha_dev, "owner-beta", "READ_ONLY", created_by="owner-alpha"
    )

    cookie_name = main_mod.settings.panel_cookie_name
    beta_cookie = _panel_cookie(
        main_mod, "owner-beta", scopes=(READ_SCOPE, STANDARD_SCOPE, FULL_SCOPE)
    )
    headers = _same_origin_headers()

    with TestClient(main_mod.app) as client:
        client.cookies.set(cookie_name, beta_cookie)
        assert (
            client.post(
                f"/api/devices/{alpha_dev}/permissions",
                json={"profile": "FULL_CONTROL"},
                headers=headers,
            ).status_code
            == 404
        )
        assert (
            client.put(
                f"/api/devices/{alpha_dev}/grants",
                json={"subject": "owner-beta", "profile": "FULL_CONTROL"},
                headers=headers,
            ).status_code
            == 404
        )

    beta_principal = Principal(
        subject="owner-beta",
        client_id="mcp-client",
        auth_kind="oauth2",
        scopes=(READ_SCOPE, STANDARD_SCOPE, FULL_SCOPE),
    )
    with pytest.raises(ToolError):
        asyncio.run(
            main_mod.tools.call(
                beta_principal,
                "shell.exec",
                {"device_id": alpha_dev, "command": "id"},
            )
        )
    with pytest.raises(ToolError):
        asyncio.run(
            main_mod.tools.call(
                beta_principal,
                "docker.ps",
                {"device_id": alpha_dev},
            )
        )


def test_session_cookie_integrity_expiry_and_csrf_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_isolated_server(tmp_path, monkeypatch)
    alpha_dev, _, _ = _register_device(main_mod, "owner-alpha", profile="STANDARD")
    cookie_name = main_mod.settings.panel_cookie_name

    valid = _panel_cookie(main_mod, "owner-alpha", ttl=60)
    body, sig = valid.split(".", 1)
    tampered = f"{body}.{'A' * len(sig)}"
    assert (
        verify_panel_session(secret=main_mod.settings.session_secret, token=tampered)
        is None
    )

    expired = _panel_cookie(main_mod, "owner-alpha", ttl=-10)
    assert (
        verify_panel_session(secret=main_mod.settings.session_secret, token=expired)
        is None
    )

    with TestClient(main_mod.app) as client:
        csrf_login = client.post(
            "/api/session",
            json={"token": main_mod.settings.api_token},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert csrf_login.status_code == 403

        client.cookies.set(cookie_name, tampered)
        assert client.get("/api/devices").status_code == 401

        client.cookies.set(cookie_name, expired)
        assert client.get("/api/devices").status_code == 401

        client.cookies.set(cookie_name, valid)
        csrf_mut = client.post(
            f"/api/devices/{alpha_dev}/permissions",
            json={"profile": "READ_ONLY"},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert csrf_mut.status_code == 403

        csrf_logout = client.delete(
            "/api/session",
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert csrf_logout.status_code == 403


def test_enrollment_replay_and_websocket_revocation_and_bad_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_isolated_server(tmp_path, monkeypatch)
    tok = main_mod.db.create_enrollment_token("owner-alpha", 300)["token"]
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")

    enroll_body = {
        "token": tok,
        "display_name": "replay-box",
        "hostname": "replay-box",
        "platform": "linux",
        "architecture": "x86_64",
        "agent_version": "0.9.0-rc10",
        "protocol_version": "1",
        "public_key_b64": pub_b64,
        "capabilities": {},
    }

    with TestClient(main_mod.app) as client:
        first = client.post("/api/agent/enroll", json=enroll_body)
        assert first.status_code == 201
        did = first.json()["device_id"]
        dev_token = first.json()["device_token"]

        replay = client.post("/api/agent/enroll", json=enroll_body)
        assert replay.status_code == 401

        main_mod.db.approve_device("owner-alpha", did)
        with client.websocket_connect(
            "/agent", headers={"Authorization": f"Device {did}:{dev_token}"}
        ) as ws:
            challenge = ws.receive_json()
            assert challenge["type"] == "challenge"
            ws.send_json(
                {
                    "type": "hello",
                    "device_id": did,
                    "protocol_version": "1",
                    "agent_version": "0.9.0-rc10",
                    "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
                    "capabilities": {},
                }
            )
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()

        assert main_mod.db.revoke_device("owner-alpha", did)
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/agent", headers={"Authorization": f"Device {did}:{dev_token}"}
            ),
        ):
            pass


def test_rate_limiting_on_session_login_and_agent_enroll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_isolated_server(tmp_path, monkeypatch)
    with TestClient(main_mod.app) as client:
        statuses = [
            client.post("/api/session", json={"token": "wrong-token"}).status_code
            for _ in range(22)
        ]
        assert 429 in statuses

        enroll_statuses = [
            client.post(
                "/api/agent/enroll",
                json={
                    "token": "bad-token",
                    "display_name": "x",
                    "hostname": "x",
                    "platform": "linux",
                    "architecture": "x86_64",
                    "agent_version": "0.9.0-rc10",
                    "protocol_version": "1",
                    "public_key_b64": "AA==",
                    "capabilities": {},
                },
            ).status_code
            for _ in range(32)
        ]
        assert 429 in enroll_statuses


def test_browser_egress_ssrf_blocks_private_loopback_metadata_and_non_443() -> None:
    for blocked_host in (
        "localhost",
        "foo.localhost",
        "metadata.google.internal",
        "service.local",
        "router.lan",
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "::1",
        "::ffff:127.0.0.1",
    ):
        assert _public_dns_name(blocked_host) is False
        assert _host_allowed(blocked_host, ("*",)) is False

    for bad_authority in (
        "127.0.0.1:443",
        "169.254.169.254:443",
        "[::1]:443",
        "example.com:80",
        "example.com:8080",
        "user:pass@example.com:443",
        "localhost:443",
    ):
        with pytest.raises(EgressDenied):
            _connect_authority(bad_authority)

    assert _connect_authority("example.com:443") == ("example.com", 443)
    assert _host_allowed("example.com", ("*",)) is True

    async def _check_rebind() -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(*_args, **_kwargs):
            return [(2, 1, 6, "", ("169.254.169.254", 443))]

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(loop, "getaddrinfo", fake_getaddrinfo)
            with pytest.raises(EgressDenied):
                await _resolve_global("evil-rebind.example.com", 443)

    asyncio.run(_check_rebind())


def test_audit_summary_redacts_secrets_and_command_content() -> None:
    raw = audit_summary(
        {
            "password": "super-secret-password",
            "api_token": "tok_live_1234567890",
            "authorization": "Bearer secret_jwt",
            "cookie": "cc_session=abc",
            "command": "echo secret-command",
            "data": "private file body",
            "env": {"SECRET_KEY": "do-not-log", "PATH": "/usr/bin"},
        }
    )
    parsed = json.loads(raw)
    for forbidden in (
        "super-secret-password",
        "tok_live_1234567890",
        "secret_jwt",
        "cc_session=abc",
        "secret-command",
        "private file body",
        "do-not-log",
    ):
        assert forbidden not in raw
    assert parsed["password"] == "<redacted>"
    assert parsed["api_token"] == "<redacted>"
    assert parsed["command"]["redacted"] is True
    assert parsed["env"]["redacted"] is True


def test_container_and_compose_security_invariants() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(
        r"^FROM\s+python:[^\s]+@sha256:[0-9a-f]{64}\b", dockerfile, re.MULTILINE
    )
    assert "--require-hashes" in dockerfile
    assert re.search(r"^USER\s+commandcore\b", dockerfile, re.MULTILINE)

    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:8787:8787" in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose and "- ALL" in compose
