"""Synthetic owner-signed relay tests; controller is not signature authority."""

import base64
import json
import time
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from commandcore_agent.owner_job import DOMAIN, verify_job
from commandcore_server.agent_gateway import AgentConnection, AgentManager
from commandcore_server.auth import FULL_SCOPE, OWNER_APPROVAL_SCOPE, READ_SCOPE
from commandcore_server.db import Database
from commandcore_server.metrics import Metrics
from commandcore_server.models import Principal
from commandcore_server.tools import ToolError, ToolService


@pytest.fixture
def fixture(tmp_path):
    db = Database(str(tmp_path / "fixture.sqlite"))
    caps = {
        "local_max_permission_profile": "FULL_CONTROL",
        "privileged_helper": True,
        "owner_job_authorization_required": True,
    }
    devices = {}
    for owner in ("alice", "bob"):
        enrolled = db.register_device(
            owner_id=owner,
            display_name=owner,
            hostname=owner,
            platform="Linux",
            architecture="x86_64",
            agent_version="1",
            agent_protocol_version="1",
            public_key_b64="AAAA",
            capabilities=caps,
            auto_approve=True,
        )
        device = enrolled["device_id"]
        db.mark_online(
            device,
            ip="127.0.0.1",
            agent_version="1",
            agent_protocol_version="1",
            capabilities=caps,
        )
        assert db.set_permission(owner, device, "FULL_CONTROL")
        devices[owner] = device
    manager = AgentManager(db, Metrics(), 1024)
    service = ToolService(db, manager, 60, public_base_url="https://fixture.invalid")
    key = Ed25519PrivateKey.generate()
    frames = []

    class Socket:
        def __init__(self, device):
            self.device = device

        async def send_json(self, payload):
            frames.append(payload)
            assert payload["type"] == "job.request"
            try:
                job = verify_job(
                    payload["owner_job"],
                    public_key=key.public_key().public_bytes_raw(),
                    device_id=self.device,
                    audience=service.public_base_url,
                    now=int(time.time()),
                    maximum_profile="FULL_CONTROL",
                )
                assert job["tool"] == payload["tool"]
                assert job["arguments"] == payload["arguments"]
                assert job["execution_id"] == payload["execution_id"]
                status = "ok"
            except ValueError:
                status = "error"
            await manager._handle_result(
                self.device,
                {
                    "execution_id": payload["execution_id"],
                    "status": status,
                    "result": {"fixture": True},
                },
            )

    for device in devices.values():
        manager.connections[device] = AgentConnection(device, Socket(device))
    now = int(time.time())
    job = {
        "version": 1,
        "device_id": devices["alice"],
        "audience": service.public_base_url,
        "execution_id": str(uuid.uuid4()),
        "nonce": "a" * 64,
        "issued_at": now,
        "expires_at": now + 60,
        "profile": "FULL_CONTROL",
        "tool": "fs.write",
        "arguments": {"path": "/fixture/file", "data": "fixture-value"},
    }

    def sign(**overrides):
        payload = json.dumps(dict(job, **overrides)).encode()
        return {
            "payload_b64": base64.b64encode(payload).decode(),
            "signature_b64": base64.b64encode(key.sign(DOMAIN + payload)).decode(),
        }

    alice = Principal(
        "alice", "fixture-client", "oauth2", (FULL_SCOPE,), "https://issuer.invalid/"
    )
    bob = Principal(
        "bob", "fixture-client", "oauth2", (FULL_SCOPE,), "https://issuer.invalid/"
    )
    return service, manager, db, devices, frames, sign, job, alice, bob


@pytest.mark.asyncio
async def test_exact_signed_relay_and_duplicate_is_not_redispatched(fixture):
    svc, manager, db, _, frames, sign, job, alice, _ = fixture
    envelope = sign()
    result = await svc.relay_owner_job(alice, envelope)
    assert result["status"] == "ok"
    assert result["execution_id"] == job["execution_id"]
    assert frames[0]["owner_job"] == envelope
    assert "owner_job" not in frames[0]["arguments"]
    assert not manager.jobs
    with pytest.raises(ToolError):
        await svc.relay_owner_job(alice, envelope)
    assert len(frames) == 1
    assert len(db.list_jobs("alice")) == 1
    persisted = json.dumps(db.recent_audit("alice"))
    assert envelope["payload_b64"] not in persisted
    assert envelope["signature_b64"] not in persisted
    assert "fixture-value" not in persisted


@pytest.mark.asyncio
async def test_foreign_owner_and_wrong_scope_denied_before_dispatch(fixture):
    svc, manager, db, devices, frames, sign, job, alice, bob = fixture
    for p in (
        bob,
        Principal("alice", "fixture-client", "oauth2", (READ_SCOPE,), alice.issuer),
        Principal("alice", "fixture-client"),
    ):
        with pytest.raises(ToolError):
            await svc.relay_owner_job(p, sign())
    with pytest.raises(ToolError):
        await svc.relay_owner_job(alice, sign(device_id=devices["bob"]))
    assert not frames and not manager.jobs and not db.list_jobs("alice")


@pytest.mark.asyncio
async def test_device_capability_and_malformed_envelope_denied(fixture):
    svc, manager, db, devices, frames, sign, job, alice, _ = fixture
    for overrides in (
        {"tool": "browser.open"},
        {"tool": "shell.exec", "arguments": {"command": "fixture"}},
        {"arguments": {"device_id": devices["bob"]}},
        {"audience": "https://foreign.invalid"},
        {"profile": "STANDARD"},
        {"execution_id": "not-uuid"},
        {"expires_at": job["issued_at"]},
    ):
        with pytest.raises(ToolError):
            await svc.relay_owner_job(alice, sign(**overrides))
    db.mark_online(
        devices["alice"],
        ip="127.0.0.1",
        agent_version="1",
        agent_protocol_version="1",
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
        },
    )
    with pytest.raises(ToolError):
        await svc.relay_owner_job(alice, sign())
    assert not frames and not manager.jobs


@pytest.mark.asyncio
async def test_controller_cannot_turn_invalid_signature_into_valid_job(fixture):
    svc, manager, db, _, frames, sign, job, alice, _ = fixture
    envelope = sign()
    envelope["signature_b64"] = base64.b64encode(b"\0" * 64).decode()
    with pytest.raises(ToolError, match="error"):
        await svc.relay_owner_job(alice, envelope)
    assert len(frames) == 1
    assert not manager.jobs
    assert db.list_jobs("alice")[0]["status"] == "error"


@pytest.mark.asyncio
async def test_relay_to_real_local_helper(fixture, tmp_path, monkeypatch):
    import asyncio
    import os

    from commandcore_agent.executor import Executor
    from commandcore_agent.owner_job_guard import initialize_ledger
    from commandcore_agent.privileged_helper import HelperServer

    if os.geteuid() != 0:
        pytest.skip("root-owned disposable helper fixture")
    svc, manager, db, devices, frames, _, job, alice, bob = fixture
    key = Ed25519PrivateKey.generate()
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir(mode=0o700)
    ledger = ledger_dir / "spent.sqlite"
    initialize_ledger(ledger)
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"x" * 48)
    secret.chmod(0o640)
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "configured_max_permission_profile": "FULL_CONTROL",
                "allowed_helper_uids": [os.getuid()],
                "owner_job_authorization": {
                    "public_key_b64": base64.b64encode(
                        key.public_key().public_bytes_raw()
                    ).decode(),
                    "device_id": devices["alice"],
                    "audience": svc.public_base_url,
                    "ledger_path": str(ledger),
                },
            }
        )
    )
    sock = tmp_path / "helper.sock"
    monkeypatch.setenv("COMMANDCORE_AGENT_POLICY", str(policy))
    monkeypatch.setenv("COMMANDCORE_HELPER_SOCKET", str(sock))
    monkeypatch.setenv("COMMANDCORE_HELPER_SECRET", str(secret))
    helper = HelperServer(str(sock), str(secret), str(policy), None)
    server = await asyncio.start_unix_server(helper.handle, path=str(sock))
    executor = Executor()
    target = tmp_path / "fixture.txt"
    target.write_text("initial")

    def approval(data):
        now = int(time.time())
        raw = json.dumps(
            dict(
                job,
                execution_id=str(uuid.uuid4()),
                nonce=os.urandom(32).hex(),
                issued_at=now,
                expires_at=now + 60,
                arguments={"path": str(target), "data": data},
            )
        ).encode()
        return {
            "payload_b64": base64.b64encode(raw).decode(),
            "signature_b64": base64.b64encode(key.sign(DOMAIN + raw)).decode(),
        }

    class RelaySocket:
        tamper = False

        async def send_json(self, payload):
            frames.append(payload)
            args = dict(payload["arguments"])
            if self.tamper:
                args["data"] = "controller alteration"

            async def output(stream, data):
                raise AssertionError("unexpected fixture output")

            outcome = await executor.execute(
                payload["execution_id"],
                payload["permission_profile"],
                payload["tool"],
                args,
                output,
                owner_job=payload.get("owner_job"),
            )
            await manager._handle_result(
                devices["alice"],
                {
                    "execution_id": payload["execution_id"],
                    **outcome,
                },
            )

    relay = RelaySocket()
    manager.connections[devices["alice"]] = AgentConnection(devices["alice"], relay)
    try:
        signed = approval("approved")
        with pytest.raises(ToolError):
            await svc.relay_owner_job(bob, signed)
        assert not frames and target.read_text() == "initial"
        forged = approval("forged")
        forged["signature_b64"] = base64.b64encode(bytes(64)).decode()
        with pytest.raises(ToolError):
            await svc.relay_owner_job(alice, forged)
        assert target.read_text() == "initial"
        relay.tamper = True
        with pytest.raises(ToolError):
            await svc.relay_owner_job(alice, approval("not altered"))
        assert target.read_text() == "initial"
        relay.tamper = False
        assert (await svc.relay_owner_job(alice, signed))["status"] == "ok"
        assert target.read_text() == "approved"
        target.write_text("local edit")
        with pytest.raises(ToolError):
            await svc.relay_owner_job(alice, signed)
        assert target.read_text() == "local edit"
        assert len(frames) == 3
        assert not manager.jobs
    finally:
        server.close()
        await server.wait_closed()


def _set_temporary_capability(db, device, enabled=True):
    db.mark_online(
        device,
        ip="127.0.0.1",
        agent_version="1",
        agent_protocol_version="1",
        capabilities={
            "local_max_permission_profile": "FULL_CONTROL",
            "privileged_helper": True,
            "owner_job_authorization_required": True,
            "temporary_owner_job_authorization_enabled": enabled,
        },
    )


def approval(principal):
    return Principal(
        principal.subject,
        "independent-signer",
        "oauth2",
        (OWNER_APPROVAL_SCOPE,),
        principal.issuer,
    )


@pytest.mark.asyncio
async def test_one_signed_temporary_operation_does_not_raise_persistent_permissions(
    fixture,
):
    svc, manager, db, devices, frames, sign, job, alice, bob = fixture
    device = devices["alice"]
    assert db.set_permission("alice", device, "STANDARD")
    env = sign(tool="shell.exec", arguments={"command": "id -u", "timeout_ms": 1000})
    # No opt-in: ordinary and temporary signed dispatch fail closed.
    with pytest.raises(ToolError):
        await svc.relay_owner_job(alice, env)
    with pytest.raises(ToolError, match="temporary_owner_job_not_eligible"):
        await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert not frames
    _set_temporary_capability(db, device)
    before = db.get_accessible_device("alice", device)
    assert svc._effective_device_profile(alice, before) == "STANDARD"
    with pytest.raises(ToolError):
        await svc.relay_owner_job(approval(bob), env, temporary=True)
    result = await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert result["status"] == "ok"
    assert frames[0]["permission_profile"] == "FULL_CONTROL"
    assert frames[0]["temporary_owner_job"] is True
    assert frames[0]["owner_job"] == env
    after = db.get_accessible_device("alice", device)
    assert svc._effective_device_profile(alice, after) == "STANDARD"
    assert after["permission_profile"] == before["permission_profile"]
    assert (
        after["access_max_permission_profile"]
        == before["access_max_permission_profile"]
    )
    with pytest.raises(ToolError):
        await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert len(frames) == 1


@pytest.mark.asyncio
async def test_temporary_mode_denies_read_only_wrong_scope_and_other_tool(fixture):
    svc, manager, db, devices, frames, sign, job, alice, bob = fixture
    device = devices["alice"]
    _set_temporary_capability(db, device)
    env = sign(tool="shell.exec", arguments={"command": "id -u", "timeout_ms": 1000})
    assert db.set_permission("alice", device, "READ_ONLY")
    with pytest.raises(ToolError, match="temporary_owner_job_not_eligible"):
        await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert db.set_permission("alice", device, "STANDARD")
    read = Principal("alice", "fixture-client", "oauth2", (READ_SCOPE,), alice.issuer)
    with pytest.raises(ToolError):
        await svc.relay_owner_job(read, env, temporary=True)
    with pytest.raises(ToolError, match="temporary_owner_job_not_eligible"):
        await svc.relay_owner_job(approval(alice), sign(), temporary=True)
    assert not frames


@pytest.mark.asyncio
async def test_temporary_mode_invalid_signature_still_denied_by_helper(fixture):
    svc, manager, db, devices, frames, sign, job, alice, bob = fixture
    device = devices["alice"]
    assert db.set_permission("alice", device, "STANDARD")
    _set_temporary_capability(db, device)
    env = sign(tool="shell.exec", arguments={"command": "id -u", "timeout_ms": 1000})
    env["signature_b64"] = base64.b64encode(bytes(64)).decode()
    with pytest.raises(ToolError):
        await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert len(frames) == 1
    after = db.get_accessible_device("alice", device)
    assert svc._effective_device_profile(alice, after) == "STANDARD"


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["Windows", "macOS", "Android", "iOS", "FreeBSD"])
async def test_temporary_pilot_does_not_dispatch_unsupported_platforms(
    fixture, platform
):
    svc, manager, db, devices, frames, sign, _, alice, _ = fixture
    device = devices["alice"]
    assert db.set_permission("alice", device, "STANDARD")
    _set_temporary_capability(db, device)
    with db.lock:
        db.conn.execute("UPDATE devices SET platform=? WHERE id=?", (platform, device))
        db.conn.commit()
    env = sign(
        tool="shell.exec", arguments={"command": "fixture-marker", "timeout_ms": 1000}
    )
    with pytest.raises(ToolError, match="temporary_owner_job_not_eligible"):
        await svc.relay_owner_job(approval(alice), env, temporary=True)
    assert not frames and not manager.jobs
    assert db.get_accessible_device("alice", device)["permission_profile"] == "STANDARD"


@pytest.mark.asyncio
async def test_approval_scope_cannot_use_ordinary_tools_or_full_bearer_temporary(
    fixture,
):
    svc, manager, db, devices, frames, sign, _, alice, _ = fixture
    assert db.set_permission("alice", devices["alice"], "STANDARD")
    _set_temporary_capability(db, devices["alice"])
    p = approval(alice)
    for tool, args in (
        ("devices.list", {}),
        (
            "shell.exec",
            {"device_id": devices["alice"], "command": "id -u", "timeout_ms": 1000},
        ),
    ):
        with pytest.raises(ToolError) as error:
            await svc.call(p, tool, args)
        assert error.value.code == "insufficient_scope"
    env = sign(tool="shell.exec", arguments={"command": "id -u", "timeout_ms": 1000})
    with pytest.raises(ToolError, match="owner_job_oauth_required"):
        await svc.relay_owner_job(alice, env, temporary=True)
    with pytest.raises(ToolError, match="owner_job_oauth_required"):
        await svc.relay_owner_job(p, env)
    assert not frames
