"""Exercise the actual helper socket with synthetic owner approvals."""

import asyncio
import base64
import json
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from commandcore_agent.helper_client import HelperClient
from commandcore_agent.owner_job import DOMAIN
from commandcore_agent.owner_job_guard import initialize_ledger
from commandcore_agent.privileged_helper import HelperServer


@pytest.mark.asyncio
@pytest.mark.skipif(os.geteuid() != 0, reason="root-owned disposable helper fixture")
async def test_owner_signed_helper_gate(tmp_path, monkeypatch):
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir(mode=0o700)
    ledger = ledger_dir / "spent.sqlite"
    initialize_ledger(ledger)
    with pytest.raises(FileExistsError):
        initialize_ledger(ledger)
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"x" * 48)
    secret.chmod(0o640)
    key = Ed25519PrivateKey.generate()
    policy = tmp_path / "policy.json"
    config = {
        "configured_max_permission_profile": "FULL_CONTROL",
        "allowed_helper_uids": [os.getuid()],
        "owner_job_authorization": {
            "public_key_b64": base64.b64encode(
                key.public_key().public_bytes_raw()
            ).decode(),
            "device_id": "fixture-device",
            "audience": "fixture-controller",
            "ledger_path": str(ledger),
        },
    }
    policy.write_text(json.dumps(config))
    sock = tmp_path / "helper.sock"
    target = tmp_path / "fixture.txt"
    client = HelperClient(str(sock), str(secret), timeout=2)

    def sign(eid, nonce, data, **overrides):
        now = int(time.time())
        job = {
            "version": 1,
            "device_id": "fixture-device",
            "audience": "fixture-controller",
            "execution_id": eid,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": now + 60,
            "profile": "FULL_CONTROL",
            "tool": "fs.write",
            "arguments": {"path": str(target), "data": data},
            **overrides,
        }
        payload = json.dumps(job).encode()
        return {
            "payload_b64": base64.b64encode(payload).decode(),
            "signature_b64": base64.b64encode(key.sign(DOMAIN + payload)).decode(),
        }

    async def start():
        helper = HelperServer(str(sock), str(secret), str(policy), None)
        return await asyncio.start_unix_server(helper.handle, path=str(sock))

    async def output(stream, data):
        raise AssertionError("unexpected output")

    async def execute(eid, envelope=None, data="unsigned alteration"):
        return await client.execute(
            eid,
            "fs.write",
            {"path": str(target), "data": data},
            output,
            owner_job=envelope,
        )

    server = await start()
    try:
        probe = await client.probe()
        assert probe["available"] is True
        assert probe["owner_job_authorization_required"] is True
        assert probe["temporary_owner_job_authorization_enabled"] is False
        shell_args = {"command": "true", "timeout_ms": 1000}
        temporary = sign(
            "temporary", "9" * 64, "", tool="shell.exec", arguments=shell_args
        )

        async def temp_call(eid, envelope):
            return await client.execute(
                eid,
                "shell.exec",
                shell_args,
                output,
                owner_job=envelope,
                temporary_owner_job=True,
            )

        assert (await temp_call("temporary", temporary))[
            "error"
        ] == "temporary_owner_job_local_opt_in_required"
        config["temporary_owner_job_authorization_enabled"] = True
        policy.write_text(json.dumps(config))
        assert (await client.probe())[
            "temporary_owner_job_authorization_enabled"
        ] is True
        assert (await temp_call("temporary-unsigned", None))[
            "error"
        ] == "temporary_owner_job_local_opt_in_required"
        assert (await temp_call("temporary", temporary))["status"] == "ok"
        assert (await temp_call("temporary", temporary))[
            "error"
        ] == "owner_job_authorization_denied"
        revoked = sign(
            "temporary-revoked", "8" * 64, "", tool="shell.exec", arguments=shell_args
        )
        config["temporary_owner_job_authorization_enabled"] = False
        policy.write_text(json.dumps(config))
        assert (await temp_call("temporary-revoked", revoked))[
            "error"
        ] == "temporary_owner_job_local_opt_in_required"
        assert (await client.probe())[
            "temporary_owner_job_authorization_enabled"
        ] is False
        assert (await execute("unsigned"))["error"] == "owner_job_authorization_denied"
        assert not target.exists()
        signed = sign("signed", "a" * 64, "approved")
        assert (await execute("other-id", signed))[
            "error"
        ] == "owner_job_authorization_denied"
        wrong = sign("foreign", "b" * 64, "bad", device_id="other-device")
        assert (await execute("foreign", wrong))[
            "error"
        ] == "owner_job_authorization_denied"
        assert not target.exists()
        assert (await execute("signed", signed))[
            "error"
        ] == "owner_job_authorization_denied"
        assert not target.exists()
        assert (await execute("signed", signed, "approved"))["status"] == "ok"
        assert target.read_text() == "approved"
        target.write_text("local edit")
        assert (await execute("signed", signed, "approved"))[
            "error"
        ] == "owner_job_authorization_denied"
        assert target.read_text() == "local edit"
    finally:
        server.close()
        await server.wait_closed()
    # Simulate helper restart; the locally protected approval ledger persists.
    server = await start()
    try:
        assert (await execute("signed", signed, "approved"))[
            "error"
        ] == "owner_job_authorization_denied"
        fresh = sign("fresh", "c" * 64, "fresh")
        ledger.chmod(0o666)
        assert (await execute("fresh", fresh, "fresh"))[
            "error"
        ] == "owner_job_authorization_denied"
        assert target.read_text() == "local edit"
        ledger.chmod(0o600)
        assert (await execute("fresh", fresh, "fresh"))["status"] == "ok"
        assert target.read_text() == "fresh"
        from commandcore_agent.executor import Executor

        monkeypatch.setenv("COMMANDCORE_AGENT_POLICY", str(policy))
        monkeypatch.setenv("COMMANDCORE_HELPER_SOCKET", str(sock))
        monkeypatch.setenv("COMMANDCORE_HELPER_SECRET", str(secret))
        executor = Executor()
        agent_approval = sign("agent", "e" * 64, "via Agent")
        args = {"path": str(target), "data": "via Agent"}
        denied = await executor.execute(
            "agent", "FULL_CONTROL", "fs.write", args, output
        )
        assert denied["error"] == "owner_job_authorization_denied"
        assert target.read_text() == "fresh"
        accepted = await executor.execute(
            "agent", "FULL_CONTROL", "fs.write", args, output, owner_job=agent_approval
        )
        assert accepted["status"] == "ok"
        assert target.read_text() == "via Agent"
        # Missing or malformed config cannot fall back to unsigned behavior.
        config["owner_job_authorization"] = None
        policy.write_text(json.dumps(config))
        assert (await execute("broken"))["error"] == "owner_job_authorization_denied"
        config["owner_job_authorization"] = {
            "public_key_b64": base64.b64encode(
                key.public_key().public_bytes_raw()
            ).decode(),
            "device_id": "fixture-device",
            "audience": "fixture-controller",
            "ledger_path": str(ledger),
        }
        policy.write_text(json.dumps(config))
        ledger.rename(ledger.with_suffix(".saved"))
        assert (await execute("missing", sign("missing", "d" * 64, "bad"), "bad"))[
            "error"
        ] == "owner_job_authorization_denied"
        assert not ledger.exists()
        assert target.read_text() == "via Agent"
        # Stale controller capability must not silently downgrade a signed job.
        config.pop("owner_job_authorization")
        policy.write_text(json.dumps(config))
        assert (await execute("stale", sign("stale", "f" * 64, "bad"), "bad"))[
            "error"
        ] == "owner_job_authorization_denied"
        assert target.read_text() == "via Agent"
    finally:
        server.close()
        await server.wait_closed()
