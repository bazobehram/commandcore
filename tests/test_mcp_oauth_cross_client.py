"""Cross-client MCP/OAuth compatibility and security boundary regression tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest
from commandcore_server.auth import (
    ADMIN_SCOPE,
    FULL_SCOPE,
    READ_SCOPE,
    STANDARD_SCOPE,
    OAuthSettings,
    OAuthVerifier,
)
from commandcore_server.db import Database
from commandcore_server.mcp import MCPHandler
from commandcore_server.mcp_protocol import LEGACY_PROTOCOLS, MODERN_PROTOCOL
from commandcore_server.metrics import Metrics
from commandcore_server.tools import (
    CORE_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
    ToolService,
)
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

ISSUER = "https://idp.fixture.invalid/"
AUDIENCE = "https://mcp.fixture.invalid/mcp"
RESOURCE_METADATA = "https://mcp.fixture.invalid/.well-known/oauth-protected-resource"


class _FakeAgents:
    def __init__(self):
        self.calls: list[tuple[str, str, str, str]] = []

    async def dispatch(self, *, owner_id, device, tool, arguments, timeout_ms):
        self.calls.append((owner_id, device["id"], device["permission_profile"], tool))
        return SimpleNamespace(
            execution_id="fixture-execution",
            status="ok",
            exit_code=0,
            result={"tool": tool, "device_id": device["id"]},
            stdout="ok",
            stderr="",
            error=None,
            output_capture={},
        )


def _scope_challenge(scope: str) -> str:
    return (
        f'Bearer resource_metadata="{RESOURCE_METADATA}", '
        f'scope="{scope}", error="insufficient_scope", '
        'error_description="Additional authorization is required for this tool"'
    )


@pytest.fixture
def signed_mcp_env(tmp_path: Path, monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = OAuthVerifier(
        OAuthSettings(
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_url="https://idp.fixture.invalid/.well-known/jwks.json",
        )
    )
    monkeypatch.setattr(
        verifier.jwks,
        "get_signing_key_from_jwt",
        lambda token: SimpleNamespace(key=key.public_key()),
    )
    monkeypatch.setenv("COMMANDCORE_UI_TASK_DB", str(tmp_path / "ui-tasks.sqlite3"))
    db = Database(str(tmp_path / "cross-client.sqlite3"))
    agents = _FakeAgents()
    devices: dict[str, str] = {}
    for owner, profile in (
        ("alice-ro", "READ_ONLY"),
        ("alice-std", "STANDARD"),
        ("alice-full", "FULL_CONTROL"),
        ("bob-full", "FULL_CONTROL"),
    ):
        owner_sub = "bob" if owner.startswith("bob") else "alice"
        enrolled = db.register_device(
            owner_id=owner_sub,
            display_name=owner,
            hostname=f"{owner}.local",
            platform="Linux",
            architecture="x86_64",
            agent_version="0.9.0",
            agent_protocol_version="1",
            public_key_b64="AA==",
            capabilities={
                "local_max_permission_profile": "FULL_CONTROL",
                "privileged_helper": True,
            },
            auto_approve=True,
        )
        device_id = enrolled["device_id"]
        db.mark_online(
            device_id,
            ip="127.0.0.1",
            agent_version="0.9.0",
            agent_protocol_version="1",
            capabilities={
                "local_max_permission_profile": "FULL_CONTROL",
                "privileged_helper": True,
            },
        )
        assert db.set_permission(owner_sub, device_id, profile)
        devices[owner] = device_id

    tools = ToolService(db, agents, 60)
    full_handler = MCPHandler(
        tools,
        Metrics(),
        "fixture",
        _scope_challenge,
        definitions=TOOL_DEFINITIONS,
        name="CommandCore",
    )
    core_handler = MCPHandler(
        tools,
        Metrics(),
        "fixture",
        _scope_challenge,
        definitions=CORE_TOOL_DEFINITIONS,
        name="CommandCore Core",
    )
    app = FastAPI()

    @app.post("/mcp")
    @app.post("/mcp/core")
    async def endpoint(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32001, "message": "Unauthorized"},
                },
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{RESOURCE_METADATA}", '
                        f'scope="{READ_SCOPE} {STANDARD_SCOPE} {FULL_SCOPE}"'
                    )
                },
            )
        try:
            principal = verifier.verify(auth.removeprefix("Bearer "))
        except jwt.PyJWTError:
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32001, "message": "Unauthorized"},
                },
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{RESOURCE_METADATA}", '
                        f'scope="{READ_SCOPE} {STANDARD_SCOPE} {FULL_SCOPE}", '
                        'error="invalid_token"'
                    )
                },
            )
        handler = core_handler if request.url.path == "/mcp/core" else full_handler
        return await handler.handle(request, principal)

    def sign(
        subject: str,
        *,
        scopes: tuple[str, ...] = (READ_SCOPE, STANDARD_SCOPE, FULL_SCOPE),
        audience: str = AUDIENCE,
        issuer: str = ISSUER,
        exp_offset: int = 300,
    ) -> str:
        now = int(time.time())
        return jwt.encode(
            {
                "sub": subject,
                "iss": issuer,
                "aud": audience,
                "iat": now - 10,
                "exp": now + exp_offset,
                "scope": " ".join(scopes),
                "client_id": "claude-fixture-client",
            },
            key,
            algorithm="RS256",
            headers={"kid": "fixture"},
        )

    with TestClient(app) as client:
        yield SimpleNamespace(
            client=client,
            db=db,
            devices=devices,
            agents=agents,
            sign=sign,
        )


@pytest.mark.parametrize(
    "discovery_env,expected_scopes",
    [
        (None, f"{READ_SCOPE} {STANDARD_SCOPE} {FULL_SCOPE}"),
        ("commandcore:read", READ_SCOPE),
        ("commandcore:read,commandcore:standard", f"{READ_SCOPE} {STANDARD_SCOPE}"),
    ],
)
def test_real_server_401_and_protected_resource_metadata_align(
    tmp_path: Path, discovery_env: str | None, expected_scopes: str
):
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "apps/server"),
            "COMMANDCORE_DATA_DIR": str(tmp_path),
            "COMMANDCORE_API_TOKEN": "x" * 40,
            "COMMANDCORE_PANEL_SESSION_SECRET": "y" * 40,
            "COMMANDCORE_PUBLIC_BASE_URL": "https://commandcore.example",
            "COMMANDCORE_MCP_BASE_URL": "https://commandcore.example/mcp",
            "COMMANDCORE_OAUTH_ENABLED": "true",
            "COMMANDCORE_OAUTH_ISSUER": "https://commandcore.example/identity/api",
            "COMMANDCORE_OAUTH_AUDIENCE": "https://commandcore.example/mcp",
            "COMMANDCORE_OAUTH_JWKS_URL": "https://commandcore.example/identity/api/jwks",
        }
    )
    if discovery_env is None:
        env.pop("COMMANDCORE_OAUTH_DISCOVERY_SCOPES", None)
    else:
        env["COMMANDCORE_OAUTH_DISCOVERY_SCOPES"] = discovery_env

    script = """
import json
from fastapi.testclient import TestClient
from commandcore_server.main import app

c = TestClient(app)
out = {}
for path in [
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-protected-resource/mcp/core",
]:
    r = c.get(path)
    out[path] = {"status": r.status_code, "json": r.json()}
for mcp_path in ["/mcp", "/mcp/core"]:
    r = c.post(mcp_path, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    out[mcp_path] = {"status": r.status_code, "www_auth": r.headers.get("www-authenticate", "")}
print(json.dumps(out))
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    expected_list = expected_scopes.split()
    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource/mcp/core",
    ):
        assert data[path]["status"] == 200
        assert data[path]["json"]["resource"] == "https://commandcore.example/mcp"
        assert data[path]["json"]["scopes_supported"] == expected_list
        assert ADMIN_SCOPE not in data[path]["json"]["scopes_supported"]
    for mcp_path in ("/mcp", "/mcp/core"):
        assert data[mcp_path]["status"] == 401
        hdr = data[mcp_path]["www_auth"]
        assert f'scope="{expected_scopes}"' in hdr
        assert (
            'resource_metadata="https://commandcore.example/.well-known/oauth-protected-resource"'
            in hdr
        )
        assert ADMIN_SCOPE not in hdr


@pytest.mark.parametrize("path", ["/mcp", "/mcp/core"])
@pytest.mark.parametrize("streaming", [False, True])
def test_2025_11_25_generic_client_gets_http_403_step_up_before_stream(
    signed_mcp_env, path: str, streaming: bool
):
    env = signed_mcp_env
    token = env.sign("alice", scopes=(READ_SCOPE,))
    params = {
        "name": "shell.exec",
        "arguments": {"device_id": env.devices["alice-full"], "command": "uname -a"},
    }
    if streaming:
        params["_meta"] = {"progressToken": "prog-1"}
    headers = {
        "Authorization": f"Bearer {token}",
        "Mcp-Protocol-Version": "2025-11-25",
        "Accept": "text/event-stream, application/json"
        if streaming
        else "application/json",
    }
    resp = env.client.post(
        path,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
        headers=headers,
    )
    assert resp.status_code == 403
    assert resp.headers["content-type"].startswith("application/json")
    www_auth = resp.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in www_auth
    assert f'scope="{READ_SCOPE} {STANDARD_SCOPE}"' in www_auth
    assert ADMIN_SCOPE not in www_auth
    assert env.agents.calls == []


@pytest.mark.parametrize("path", ["/mcp", "/mcp/core"])
def test_2025_11_25_standard_token_docker_step_up_includes_cumulative_union(
    signed_mcp_env, path: str
):
    env = signed_mcp_env
    token = env.sign("alice", scopes=(READ_SCOPE, STANDARD_SCOPE))
    resp = env.client.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "docker.ps",
                "arguments": {"device_id": env.devices["alice-full"]},
            },
        },
        headers={
            "Authorization": f"Bearer {token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert resp.status_code == 403
    www_auth = resp.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in www_auth
    assert f'scope="{READ_SCOPE} {STANDARD_SCOPE} {FULL_SCOPE}"' in www_auth
    assert env.agents.calls == []


@pytest.mark.parametrize("path", ["/mcp", "/mcp/core"])
def test_chatgpt_apps_sdk_2025_11_25_and_modern_preserve_http_200_meta_challenge(
    signed_mcp_env, path: str
):
    env = signed_mcp_env
    token = env.sign("alice", scopes=(READ_SCOPE,))

    # 1. ChatGPT Apps SDK on 2025-11-25 (with openai/session in _meta)
    r_legacy = env.client.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-full"], "command": "id"},
                "_meta": {"openai/session": "conv-123"},
            },
        },
        headers={
            "Authorization": f"Bearer {token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert r_legacy.status_code == 200
    res = r_legacy.json()["result"]
    assert res["isError"] is True
    assert res["structuredContent"]["error"] == "insufficient_scope"
    assert (
        f'scope="{READ_SCOPE} {STANDARD_SCOPE}"'
        in res["_meta"]["mcp/www_authenticate"][0]
    )

    # 2. Modern MCP (2026-07-28)
    r_modern = env.client.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-full"], "command": "id"},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        },
        headers={
            "Authorization": f"Bearer {token}",
            "Mcp-Protocol-Version": MODERN_PROTOCOL,
            "Mcp-Method": "tools/call",
            "Mcp-Name": "shell.exec",
        },
    )
    assert r_modern.status_code == 200
    mres = r_modern.json()["result"]
    assert mres["isError"] is True
    assert (
        f'scope="{READ_SCOPE} {STANDARD_SCOPE}"'
        in mres["_meta"]["mcp/www_authenticate"][0]
    )
    assert env.agents.calls == []


@pytest.mark.parametrize("protocol", sorted(LEGACY_PROTOCOLS - {"2025-11-25"}))
def test_older_legacy_protocols_preserve_http_200_tool_error(
    signed_mcp_env, protocol: str
):
    env = signed_mcp_env
    token = env.sign("alice", scopes=(READ_SCOPE,))
    resp = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-full"], "command": "id"},
            },
        },
        headers={
            "Authorization": f"Bearer {token}",
            "Mcp-Protocol-Version": protocol,
        },
    )
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["isError"] is True
    assert res["structuredContent"]["error"] == "insufficient_scope"
    assert env.agents.calls == []


def test_full_scope_token_still_enforces_device_profiles_and_tenant_isolation(
    signed_mcp_env,
):
    env = signed_mcp_env
    full_token = env.sign("alice", scopes=(READ_SCOPE, STANDARD_SCOPE, FULL_SCOPE))
    headers = {
        "Authorization": f"Bearer {full_token}",
        "Mcp-Protocol-Version": "2025-11-25",
    }

    # READ_ONLY device blocks shell.exec even with commandcore:full token
    r_ro = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-ro"], "command": "id"},
            },
        },
        headers=headers,
    )
    assert r_ro.status_code == 200
    assert r_ro.json()["result"]["isError"] is True
    assert r_ro.json()["result"]["structuredContent"]["error"] == "permission_denied"

    # STANDARD device allows shell.exec, blocks docker.ps
    r_std_shell = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-std"], "command": "id"},
            },
        },
        headers=headers,
    )
    assert r_std_shell.status_code == 200
    assert r_std_shell.json()["result"]["isError"] is False

    r_std_docker = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "docker.ps",
                "arguments": {"device_id": env.devices["alice-std"]},
            },
        },
        headers=headers,
    )
    assert r_std_docker.status_code == 200
    assert r_std_docker.json()["result"]["isError"] is True
    assert (
        r_std_docker.json()["result"]["structuredContent"]["error"]
        == "permission_denied"
    )

    # FULL_CONTROL device allows docker.ps
    r_full_docker = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "docker.ps",
                "arguments": {"device_id": env.devices["alice-full"]},
            },
        },
        headers=headers,
    )
    assert r_full_docker.status_code == 200
    assert r_full_docker.json()["result"]["isError"] is False

    # Cross-user device denied even with commandcore:full token
    r_cross = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "docker.ps",
                "arguments": {"device_id": env.devices["bob-full"]},
            },
        },
        headers=headers,
    )
    assert r_cross.status_code == 200
    assert r_cross.json()["result"]["isError"] is True
    assert r_cross.json()["result"]["structuredContent"]["error"] in {
        "device_not_found",
        "permission_denied",
    }

    # Immediate permission downgrade enforcement even with existing commandcore:full token
    assert env.db.set_permission("alice", env.devices["alice-full"], "READ_ONLY")
    r_downgraded = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "shell.exec",
                "arguments": {"device_id": env.devices["alice-full"], "command": "id"},
            },
        },
        headers=headers,
    )
    assert r_downgraded.status_code == 200
    assert r_downgraded.json()["result"]["isError"] is True
    assert (
        r_downgraded.json()["result"]["structuredContent"]["error"]
        == "permission_denied"
    )


def test_2025_11_25_activity_feed_details_requires_standard_scope_403(signed_mcp_env):
    env = signed_mcp_env
    token = env.sign("alice", scopes=(READ_SCOPE,))
    resp = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "activity.feed",
                "arguments": {"include_details": True},
            },
        },
        headers={
            "Authorization": f"Bearer {token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert resp.status_code == 403
    www_auth = resp.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in www_auth
    assert f'scope="{READ_SCOPE} {STANDARD_SCOPE}"' in www_auth


def test_invalid_issuer_audience_expired_and_bad_signature_rejected_with_401(
    signed_mcp_env,
):
    env = signed_mcp_env
    bad_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    bad_sig_token = jwt.encode(
        {
            "sub": "alice",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "scope": f"{READ_SCOPE} {STANDARD_SCOPE} {FULL_SCOPE}",
        },
        bad_key,
        algorithm="RS256",
        headers={"kid": "fixture"},
    )
    for bad_token in (
        env.sign("alice", issuer="https://evil.example/"),
        env.sign("alice", audience="https://evil.example/mcp"),
        env.sign("alice", exp_offset=-60),
        bad_sig_token,
    ):
        resp = env.client.post(
            "/mcp/core",
            json={"jsonrpc": "2.0", "id": 30, "method": "tools/list", "params": {}},
            headers={
                "Authorization": f"Bearer {bad_token}",
                "Mcp-Protocol-Version": "2025-11-25",
            },
        )
        assert resp.status_code == 401
        assert 'error="invalid_token"' in resp.headers["www-authenticate"]


def test_whoami_and_devices_list_surface_oauth_scope_limitation_on_full_control_device(
    signed_mcp_env,
):
    """Standard-scoped tokens on FULL_CONTROL devices must explicitly report oauth_scope_limited."""
    env = signed_mcp_env
    std_token = env.sign("alice", scopes=(READ_SCOPE, STANDARD_SCOPE))
    full_token = env.sign("alice", scopes=(READ_SCOPE, STANDARD_SCOPE, FULL_SCOPE))

    # 1. STANDARD token: FULL_CONTROL device is capped to STANDARD and flagged as oauth_scope_limited
    who_std = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {"name": "auth.whoami", "arguments": {}},
        },
        headers={
            "Authorization": f"Bearer {std_token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert who_std.status_code == 200
    body_std = who_std.json()["result"]["structuredContent"]
    assert body_std["oauth_permission_ceiling"] == "STANDARD"
    grants_std = {g["device_id"]: g for g in body_std["device_grants"]}
    full_dev = grants_std[env.devices["alice-full"]]
    assert full_dev["device_policy"] == "FULL_CONTROL"
    assert full_dev["grant_ceiling"] == "FULL_CONTROL"
    assert full_dev["local_ceiling"] == "FULL_CONTROL"
    assert full_dev["effective_permission"] == "STANDARD"
    assert full_dev["oauth_scope_limited"] is True
    assert full_dev["missing_oauth_scope"] == FULL_SCOPE
    assert "commandcore:full" in full_dev["reauth_hint"]

    # STANDARD and READ_ONLY devices are NOT flagged as oauth_scope_limited under a STANDARD token
    assert grants_std[env.devices["alice-std"]]["oauth_scope_limited"] is False
    assert grants_std[env.devices["alice-ro"]]["oauth_scope_limited"] is False

    # devices.list also surfaces effective_permission + oauth_scope_limited
    list_std = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {"name": "devices.list", "arguments": {}},
        },
        headers={
            "Authorization": f"Bearer {std_token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert list_std.status_code == 200
    devs_std = {
        d["id"]: d for d in list_std.json()["result"]["structuredContent"]["devices"]
    }
    assert devs_std[env.devices["alice-full"]]["permission_profile"] == "FULL_CONTROL"
    assert devs_std[env.devices["alice-full"]]["effective_permission"] == "STANDARD"
    assert devs_std[env.devices["alice-full"]]["oauth_scope_limited"] is True
    assert devs_std[env.devices["alice-full"]]["missing_oauth_scope"] == FULL_SCOPE

    # 2. FULL_CONTROL token: FULL_CONTROL device operates at FULL_CONTROL; STANDARD/READ_ONLY stay capped
    who_full = env.client.post(
        "/mcp/core",
        json={
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "auth.whoami", "arguments": {}},
        },
        headers={
            "Authorization": f"Bearer {full_token}",
            "Mcp-Protocol-Version": "2025-11-25",
        },
    )
    assert who_full.status_code == 200
    body_full = who_full.json()["result"]["structuredContent"]
    assert body_full["oauth_permission_ceiling"] == "FULL_CONTROL"
    grants_full = {g["device_id"]: g for g in body_full["device_grants"]}
    assert (
        grants_full[env.devices["alice-full"]]["effective_permission"] == "FULL_CONTROL"
    )
    assert grants_full[env.devices["alice-full"]]["oauth_scope_limited"] is False
    assert grants_full[env.devices["alice-std"]]["effective_permission"] == "STANDARD"
    assert grants_full[env.devices["alice-std"]]["oauth_scope_limited"] is False
    assert grants_full[env.devices["alice-ro"]]["effective_permission"] == "READ_ONLY"
    assert grants_full[env.devices["alice-ro"]]["oauth_scope_limited"] is False


def test_live_views_widget_has_no_retired_browser_tab_or_legacy_logo():
    from pathlib import Path

    html = (
        Path(__file__).resolve().parents[1] / "apps/web/commandcore-widget.html"
    ).read_text(encoding="utf-8")
    for legacy in (
        "browser-tab",
        "browser-pane",
        "browser-runtime",
        "CommandCore Live Browser",
        "iVBORw0KGgoAAAANSUhEUgAAAEgAAABICAYAAABV7bNHAAAUj0lEQVR42u2be5DcVZXH",
    ):
        assert legacy not in html, f"Retired legacy fragment still in widget: {legacy}"
