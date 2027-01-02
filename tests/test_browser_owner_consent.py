from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from commandcore_server.account_owner_consent import (
    BrowserOwnerConsent,
    eligible,
    review_page,
)
from commandcore_server.auth import FULL_SCOPE, READ_SCOPE, STANDARD_SCOPE
from commandcore_server.models import JobResult, Principal
from commandcore_server.onboarding_routes import _panel_return_path
from commandcore_server.tools import ToolError, ToolService

DEVICE = "12345678-1234-4234-8234-123456789abc"
ISSUER = "https://issuer.fixture.invalid"
ORIGIN = "https://fixture.invalid"


@pytest.fixture
def consent():
    settings = SimpleNamespace(
        owner_account_consent_enabled=True,
        owner_account_consent_pilot_subject="",
        owner_account_consent_pilot_device_id="",
        oauth_issuer=ISSUER,
        public_base_url=ORIGIN,
        panel_oauth_client_id="panel",
    )
    device = {
        "id": DEVICE,
        "is_owner": True,
        "display_name": "<script>",
        "status": "online",
        "permission_profile": "STANDARD",
        "access_max_permission_profile": "FULL_CONTROL",
        "revoked_at": None,
        "capabilities": {
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
            "owner_job_authorization_required": False,
            "controller_job_authorization_required": False,
        },
    }
    db = SimpleNamespace(
        get_accessible_device=lambda subject, device_id: (
            device if subject == "alice" and device_id == DEVICE else None
        ),
        add_audit=lambda **kwargs: None,
        list_jobs=lambda *args, **kwargs: [],
    )
    agents = SimpleNamespace(
        dispatch=AsyncMock(return_value=JobResult("fixture", "ok", {}, 0))
    )
    tools = SimpleNamespace(
        db=db,
        agents=agents,
        _resolve_device=lambda principal, args: device,
        _effective_device_profile=ToolService._effective_device_profile,
    )
    return BrowserOwnerConsent(settings, tools), device


def requester(**kwargs):
    return replace(
        Principal(
            "alice", "mcp", "oauth2", (STANDARD_SCOPE,), ISSUER, int(time.time()) + 600
        ),
        **kwargs,
    )


def owner(**kwargs):
    return replace(
        Principal(
            "alice",
            "panel",
            "oauth2-panel",
            (FULL_SCOPE,),
            ISSUER,
            int(time.time()) + 600,
        ),
        **kwargs,
    )


async def request(consent, **kwargs):
    return await consent.call(
        requester(),
        "owner_jobs.request",
        {
            "device_id": DEVICE,
            "command": "printf fixture",
            "timeout_ms": 1000,
            **kwargs,
        },
    )


@pytest.mark.asyncio
async def test_request_only_then_owner_approves_exact_once(consent):
    service, device = consent
    receipt = await request(service)
    key = receipt["execution_id"]
    assert receipt["status"] == "pending"
    assert receipt["approval_method"] == "authenticated_owner_session"
    service.tools.agents.dispatch.assert_not_called()
    for p in [requester(), owner(subject="bob"), owner(scopes=(STANDARD_SCOPE,))]:
        with pytest.raises(ValueError):
            await service.approve(p, key, lambda: True)
    service.tools.agents.dispatch.assert_not_called()
    proposal, target = service.review(owner(), key)
    proposal["arguments"]["command"] = "changed"
    assert target is device
    result = await service.approve(owner(), key, lambda: True)
    assert result.status == "ok"
    call = service.tools.agents.dispatch.call_args.kwargs
    assert call["approved_execution_id"] == key
    assert call["arguments"] == {"command": "printf fixture", "timeout_ms": 1000}
    assert call["device"]["permission_profile"] == "FULL_CONTROL"
    assert device["permission_profile"] == "STANDARD"
    with pytest.raises(ValueError):
        await service.approve(owner(), key, lambda: True)
    assert service.tools.agents.dispatch.call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"permission_profile": "READ_ONLY"},
        {"permission_profile": "FULL_CONTROL"},
        {"is_owner": False},
        {"revoked_at": "now"},
        {"status": "offline"},
        {"access_max_permission_profile": "STANDARD"},
        {
            "capabilities": {
                "local_max_permission_profile": "STANDARD",
                "privileged_helper": True,
            }
        },
        {
            "capabilities": {
                "local_max_permission_profile": "FULL_CONTROL",
                "privileged_helper": True,
                "owner_job_authorization_required": True,
                "controller_job_authorization_required": False,
            }
        },
        {
            "capabilities": {
                "local_max_permission_profile": "FULL_CONTROL",
                "privileged_helper": True,
                "owner_job_authorization_required": False,
                "controller_job_authorization_required": True,
            }
        },
    ],
)
async def test_changed_or_unsupported_device_denied(consent, change):
    service, device = consent
    receipt = await request(service)
    device.update(change)
    assert not eligible(device)
    with pytest.raises(ValueError):
        await service.approve(owner(), receipt["execution_id"], lambda: True)
    with pytest.raises(ToolError):
        await request(service)
    service.tools.agents.dispatch.assert_not_called()


@pytest.mark.asyncio
async def test_denial_cancel_expiry_and_revocation(consent):
    service, _ = consent
    first = await request(service)
    service.deny(owner(), first["execution_id"])
    with pytest.raises(ValueError):
        await service.approve(owner(), first["execution_id"], lambda: True)
    second = await request(service)
    await service.call(
        requester(), "owner_jobs.cancel", {"execution_id": second["execution_id"]}
    )
    with pytest.raises(ValueError):
        await service.approve(owner(), second["execution_id"], lambda: True)
    third = await request(service)
    with pytest.raises(ValueError):
        await service.approve(owner(), third["execution_id"], lambda: False)
    fourth = await request(service)
    # Expire the request using the existing queue's clock seam (no sleep).
    service.proposals.requester_status(
        owner="alice",
        requester_client="mcp",
        execution_id=fourth["execution_id"],
        now=int(time.time()) + 600,
    )
    with pytest.raises(ValueError):
        await service.approve(owner(), fourth["execution_id"], lambda: True)
    service.tools.agents.dispatch.assert_not_called()


@pytest.mark.asyncio
async def test_concurrent_review_and_invalid_request(consent):
    service, _ = consent
    for p in (
        requester(scopes=(READ_SCOPE,)),
        requester(expires_at=int(time.time()) + 1),
        requester(client_id="panel"),
    ):
        with pytest.raises(ToolError):
            await service.call(
                p,
                "owner_jobs.request",
                {"device_id": DEVICE, "command": "printf", "timeout_ms": 1000},
            )
    with pytest.raises(ToolError):
        await request(service, timeout_ms=999999)
    key = (await request(service))["execution_id"]
    results = await asyncio.gather(
        *(service.approve(owner(), key, lambda: True) for _ in range(2)),
        return_exceptions=True,
    )
    assert sum(isinstance(x, JobResult) for x in results) == 1
    assert service.tools.agents.dispatch.call_count == 1


@pytest.mark.asyncio
async def test_account_consent_pilot_exact_subject_and_device(consent):
    service, device = consent
    service.settings.owner_account_consent_pilot_subject = "alice"
    service.settings.owner_account_consent_pilot_device_id = DEVICE
    assert service.authorized(requester())
    assert not service.authorized(requester(subject="bob"))
    # Even an owner with a valid grant cannot request a different device.
    device["id"] = "99999999-9999-4999-8999-999999999999"
    with pytest.raises(ToolError):
        await request(service)
    device["id"] = DEVICE
    key = (await request(service))["execution_id"]
    service.settings.owner_account_consent_pilot_device_id = (
        "99999999-9999-4999-8999-999999999999"
    )
    with pytest.raises(ValueError):
        await service.approve(owner(), key, lambda: True)
    service.tools.agents.dispatch.assert_not_called()
    service.settings.owner_account_consent_pilot_device_id = DEVICE
    service.settings.owner_account_consent_pilot_subject = "bob"
    with pytest.raises(ValueError):
        await service.approve(owner(), key, lambda: True)
    service.tools.agents.dispatch.assert_not_called()
    service.settings.owner_account_consent_pilot_subject = "alice"
    result = await service.approve(owner(), key, lambda: True)
    assert result.status == "ok"
    assert service.tools.agents.dispatch.call_count == 1


def test_plain_page_exact_json_and_safe_login_return():
    key = "12345678-1234-4234-8234-123456789abc"
    page = review_page(
        key,
        {"arguments": {"command": "<script>\u202e"}},
        {"id": DEVICE, "display_name": "<img>"},
        "token",
    )
    assert "<script>" not in page and "<img>" not in page
    assert "\\u202e" in page and "Approve once" in page
    assert (
        _panel_return_path("approval:" + key) == "/owner-approval?execution_id=" + key
    )
    assert _panel_return_path("approval:https://evil.invalid") == "/"


def test_http_and_mcp_review_on_isolated_controller(tmp_path):
    import os
    import subprocess
    import sys

    script = """
import time, re
from pathlib import Path
from types import SimpleNamespace
from fastapi.testclient import TestClient
from commandcore_server import main
from commandcore_server.agent_gateway import AgentConnection
from commandcore_server.models import Principal
from commandcore_server.security import issue_panel_session

origin = main.settings.public_base_url
caps = dict(local_max_permission_profile="FULL_CONTROL", privileged_helper=True,
            owner_job_authorization_required=False, controller_job_authorization_required=False, shell=True)
device = main.db.register_device(owner_id="alice", display_name="fixture", hostname="fixture",
    platform="linux", architecture="x86_64", agent_version="0.9.7",
    agent_protocol_version="1", public_key_b64="AAAA", capabilities=caps, auto_approve=True)["device_id"]
main.db.mark_online(device, ip=None, agent_version="0.9.7", capabilities=caps, agent_protocol_version="1")
assert main.db.set_permission("alice", device, "STANDARD")
sent = []
class Socket:
    async def send_json(self, payload):
        assert payload["type"] == "job.request"
        sent.append(payload)
        await main.agents._handle_result(device, {"execution_id": payload["execution_id"], "status": "ok", "exit_code": 0, "result": {}})
main.agents.connections[device] = AgentConnection(device_id=device, websocket=Socket())
main.oauth_verifier = SimpleNamespace(verify=lambda token: Principal("alice", "fixture-mcp", "oauth2", ("commandcore:full",), main.settings.oauth_issuer, int(time.time())+600))
client = TestClient(main.app, base_url=origin, follow_redirects=False)
headers = {"Authorization": "Bearer fixture"}
def call(name, args):
    response = client.post("/mcp/core", headers=headers, json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
    assert response.status_code == 200, response.text
    return response.json()["result"]
def pending():
    data = call("owner_jobs.request", {"device_id":device, "command":"printf fixture", "timeout_ms":1000})["structuredContent"]
    assert data["status"] == "pending", data
    return data["execution_id"]
def cookie(sub="alice", scopes=("commandcore:full",), kind="oauth2-panel"):
    client.cookies.set(main.settings.panel_cookie_name, issue_panel_session(secret=main.settings.session_secret,subject=sub,ttl_seconds=600,scopes=scopes,auth_kind=kind))
def page(key):
    return client.get("/owner-approval?execution_id="+key)
def form(key, csrf, decision="approve", origin_override=origin, extra_headers=None):
    return client.post("/owner-approval", data={"execution_id":key,"csrf":csrf,"decision":decision},headers={"Origin":origin_override,"Sec-Fetch-Site":"same-origin",**(extra_headers or {})})
def token(response):
    assert response.status_code == 200, response.text
    return re.search("name='csrf' value='([a-f0-9]+)'", response.text).group(1)
key = pending()
assert not sent
assert "Sign in" in page(key).text and "printf fixture" not in page(key).text
assert form(key,"bogus").status_code == 403
cookie("bob")
assert page(key).status_code == 404
cookie("alice", ("commandcore:standard",))
assert "Sign in" in page(key).text
cookie("alice", kind="panel-cookie")
assert "Sign in" in page(key).text
cookie()
review = page(key)
assert "printf fixture" in review.text
assert "frame-ancestors 'none'" in review.headers["Content-Security-Policy"]
csrf = token(review)
assert form(key,csrf,origin_override="https://other.invalid").status_code == 403
assert form(key,csrf,extra_headers=headers).status_code == 403
assert form(key,"bogus").status_code == 403
assert not sent
assert form(key,csrf).status_code == 200
assert len(sent)==1 and sent[0]["permission_profile"]=="FULL_CONTROL"
assert sent[0]["execution_id"]==key and sent[0]["arguments"]=={"command":"printf fixture","timeout_ms":1000}
assert main.db.get_device(device)["permission_profile"]=="STANDARD"
assert form(key,csrf).status_code == 409 and len(sent)==1
status = call("owner_jobs.status", {"execution_id":key})["structuredContent"]
assert status["job_status"]=="ok" and status["exit_code"]==0
key2=pending()
assert form(key2,token(page(key2)),decision="deny").status_code==200
assert len(sent)==1
key3=pending()
csrf3=token(page(key3))
main.db.set_permission("alice",device,"READ_ONLY")
assert form(key3,csrf3).status_code==409 and len(sent)==1
# Ordinary full control requires no new confirmation, and the existing
# connection is still restricted by the standing profile.
main.db.set_permission("alice",device,"FULL_CONTROL")
assert call("shell.exec", {"device_id":device,"command":"printf ordinary","timeout_ms":1000})["structuredContent"]["status"]=="ok"
assert len(sent)==2 and sent[1]["permission_profile"]=="FULL_CONTROL"
main.db.set_permission("alice",device,"STANDARD")
assert call("shell.exec", {"device_id":device,"command":"printf ordinary","timeout_ms":1000})["structuredContent"]["status"]=="ok"
assert len(sent)==3 and sent[2]["permission_profile"]=="STANDARD"
"""
    env = os.environ.copy()
    env.update(
        {
            "COMMANDCORE_DB": str(tmp_path / "fixture.sqlite3"),
            "COMMANDCORE_UI_TASK_DB": str(tmp_path / "tasks.sqlite3"),
            "COMMANDCORE_API_TOKEN": "fixture-" + "t" * 32,
            "COMMANDCORE_PANEL_SESSION_SECRET": "fixture-" + "s" * 32,
            "COMMANDCORE_PUBLIC_BASE_URL": ORIGIN,
            "COMMANDCORE_OAUTH_ENABLED": "true",
            "COMMANDCORE_OAUTH_ISSUER": ISSUER,
            "COMMANDCORE_OAUTH_AUDIENCE": ORIGIN,
            "COMMANDCORE_OAUTH_JWKS_URL": ISSUER + "/jwks",
            "COMMANDCORE_PANEL_OAUTH_CLIENT_ID": "fixture-panel",
            "COMMANDCORE_PANEL_COOKIE_SECURE": "true",
            "COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED": "false",
            "COMMANDCORE_OWNER_ACCOUNT_CONSENT_ENABLED": "true",
            "COMMANDCORE_OWNER_JOB_PILOT_ENABLED": "false",
            "COMMANDCORE_OWNER_JOB_TEMPORARY_PILOT_ENABLED": "false",
            "COMMANDCORE_PRIVATE_OWNER_SUBJECT": "",
        }
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.asyncio
async def test_permission_rechecked_at_actual_transport(tmp_path):
    from commandcore_server.agent_gateway import AgentConnection, AgentManager
    from commandcore_server.db import Database
    from commandcore_server.metrics import Metrics

    db = Database(str(tmp_path / "test.sqlite3"))
    device_id = db.register_device(
        owner_id="alice",
        display_name="fixture",
        hostname="fixture",
        platform="Linux",
        architecture="x86_64",
        agent_version="1",
        agent_protocol_version="1",
        public_key_b64="AAAA",
        capabilities={"shell": True},
        auto_approve=True,
    )["device_id"]
    manager = AgentManager(db, Metrics(), 1024)

    sent = []

    class NoSend:
        async def send_json(self, payload):
            sent.append(payload)
            raise AssertionError("revoked approval must not be sent")

    conn = AgentConnection(device_id=device_id, websocket=NoSend())
    manager.connections[device_id] = conn
    await conn.send_lock.acquire()
    checks = [True]

    def allowed():
        return checks[0]

    task = asyncio.create_task(
        manager.dispatch(
            owner_id="alice",
            device={
                "id": device_id,
                "display_name": "fixture",
                "permission_profile": "FULL_CONTROL",
            },
            tool="shell.exec",
            arguments={"command": "not-executed"},
            timeout_ms=1000,
            approved_execution_id="fixture-consent",
            browser_consent_guard=allowed,
        )
    )
    # First check has passed, then the permission changes while waiting to send.
    for _ in range(100):
        if "fixture-consent" in manager.jobs:
            break
        await asyncio.sleep(0.01)
    assert "fixture-consent" in manager.jobs
    checks[0] = False
    conn.send_lock.release()
    result = await asyncio.wait_for(task, timeout=2)
    assert result.status == "error"
    assert "fixture-consent" not in manager.jobs
    assert not sent


@pytest.mark.asyncio
async def test_disposable_real_helper_approved_operation(
    consent, tmp_path, monkeypatch
):
    import json
    import os

    if os.geteuid() != 0 or os.getenv("COMMANDCORE_DISPOSABLE_HELPER_LAB") != "1":
        pytest.skip("root-owned helper test in explicitly disposable container only")
    from commandcore_agent.executor import Executor
    from commandcore_agent.helper_client import HelperClient
    from commandcore_agent.privileged_helper import HelperServer

    service, device = consent
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"fixture-only" * 4)
    secret.chmod(0o640)
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "configured_max_permission_profile": "FULL_CONTROL",
                "allowed_helper_uids": [os.getuid()],
            }
        )
    )
    sock = tmp_path / "helper.sock"
    monkeypatch.setenv("COMMANDCORE_AGENT_POLICY", str(policy))
    helper = HelperServer(str(sock), str(secret), str(policy), None)
    server = await asyncio.start_unix_server(helper.handle, path=str(sock))
    client = HelperClient(str(sock), str(secret), timeout=2)
    executor = Executor(helper_client=client)
    outputs = []
    calls = []

    async def dispatch(**kw):
        assert kw["browser_consent_guard"]()
        calls.append(kw)

        async def output(stream, data):
            outputs.append(data)

        return await executor.execute(
            kw["approved_execution_id"],
            kw["device"]["permission_profile"],
            kw["tool"],
            kw["arguments"],
            output,
        )

    service.tools.agents.dispatch = dispatch
    try:
        caps = await client.probe()
        assert (
            caps["available"]
            and not caps["owner_job_authorization_required"]
            and not caps["controller_job_authorization_required"]
        )
        pending = await request(service, command="id -u")
        assert not calls and not outputs
        result = await service.approve(owner(), pending["execution_id"], lambda: True)
        assert result["status"] == "ok" and "".join(outputs).strip() == "0"
        assert device["permission_profile"] == "STANDARD"
        with pytest.raises(ValueError):
            await service.approve(owner(), pending["execution_id"], lambda: True)
        assert len(calls) == 1
    finally:
        server.close()
        await server.wait_closed()
