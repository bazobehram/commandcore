"""Disposable authenticated helper tests for the delegated-dispatch opt-in."""

import asyncio
import base64
import json
import os
import time

import pytest
from commandcore_agent.cli import _job_authorization_kwargs
from commandcore_agent.controller_job import signing_message
from commandcore_agent.executor import Executor
from commandcore_agent.helper_client import HelperClient
from commandcore_agent.owner_job import DOMAIN
from commandcore_agent.owner_job_guard import initialize_ledger
from commandcore_agent.privileged_helper import HelperServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.mark.asyncio
@pytest.mark.skipif(os.geteuid() != 0, reason="root-owned disposable helper fixture")
async def test_delegated_helper_demands_exact_assertion_and_never_owner_fallback(
    tmp_path,
):
    directory = tmp_path / "ledger"
    directory.mkdir(mode=0o700)
    ledger = directory / "spent.sqlite"
    initialize_ledger(ledger)
    key = Ed25519PrivateKey.generate()
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"fixture-only" * 4)
    secret.chmod(0o640)
    policy = tmp_path / "policy.json"
    sock = tmp_path / "helper.sock"
    target = tmp_path / "marker"
    grant = {
        "public_key_b64": base64.b64encode(
            key.public_key().public_bytes_raw()
        ).decode(),
        "device_id": "fixture-device",
        "audience": "fixture-controller",
        "grant_id": "a" * 64,
        "ledger_path": str(ledger),
    }
    config = {
        "configured_max_permission_profile": "FULL_CONTROL",
        "allowed_helper_uids": [os.getuid()],
        "controller_job_authorization_required": True,
        "controller_job_authorization": grant,
    }

    def save():
        policy.write_text(json.dumps(config))

    save()
    client = HelperClient(str(sock), str(secret), timeout=2)

    def sign(eid, nonce, value, owner=False):
        now = int(time.time())
        job = {
            "version": 1,
            "device_id": grant["device_id"],
            "audience": grant["audience"],
            "execution_id": eid,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": now + 60,
            "profile": "FULL_CONTROL",
            "tool": "fs.write",
            "arguments": {"path": str(target), "data": value},
        }
        payload = json.dumps(job).encode()
        message = (
            DOMAIN + payload if owner else signing_message(grant["grant_id"], payload)
        )
        return {
            "payload_b64": base64.b64encode(payload).decode(),
            "signature_b64": base64.b64encode(key.sign(message)).decode(),
        }

    async def start():
        helper = HelperServer(str(sock), str(secret), str(policy), None)
        return await asyncio.start_unix_server(helper.handle, path=str(sock))

    async def call(eid, value, envelope=None, **extra):
        payload = {
            "action": "execute",
            "execution_id": eid,
            "permission_profile": "FULL_CONTROL",
            "tool": "fs.write",
            "arguments": {"path": str(target), "data": value},
            **extra,
        }
        if envelope is not None:
            payload["controller_job"] = envelope
        return await client._request(payload)

    denied = "controller_job_authorization_denied"
    server = await start()
    try:
        probe = await client.probe()
        assert probe["controller_job_authorization_required"] is True
        assert (await call("unsigned", "no"))["error"] == denied
        assert not target.exists()
        envelope = sign("signed", "1" * 64, "approved")
        assert (await call("other", "approved", envelope))["error"] == denied
        assert (await call("signed", "different", envelope))["error"] == denied
        assert (
            await call(
                "signed", "approved", sign("signed", "1" * 64, "approved", owner=True)
            )
        )["error"] == denied
        assert (await call("signed", "approved", envelope, owner_job=envelope))[
            "error"
        ] == denied
        assert (await call("signed", "approved", envelope, temporary_owner_job=True))[
            "error"
        ] == denied
        assert not target.exists()
        assert (await call("signed", "approved", envelope))["status"] == "ok"
        assert target.read_text() == "approved"
        target.write_text("local edit")
        assert (await call("signed", "approved", envelope))["error"] == denied
        assert target.read_text() == "local edit"
    finally:
        server.close()
        await server.wait_closed()

    server = await start()
    try:
        assert (await call("signed", "approved", envelope))["error"] == denied
        fresh = sign("fresh", "2" * 64, "new")
        # Explicit revocation has no unsigned legacy fallback.
        config["controller_job_authorization_required"] = False
        save()
        assert (await call("fresh", "new", fresh))["error"] == denied
        assert (await call("fresh", "new"))["error"] == denied
        config["controller_job_authorization_required"] = True
        config.pop("controller_job_authorization")
        save()
        assert (await call("fresh", "new"))["error"] == denied
        config["controller_job_authorization"] = grant
        config["owner_job_authorization"] = {}
        save()
        assert (await call("fresh", "new", fresh))["error"] == denied
        config.pop("owner_job_authorization")
        grant["grant_id"] = "b" * 64
        save()
        assert (await call("fresh", "new", fresh))["error"] == denied
        assert target.read_text() == "local edit"
        rotated = sign("rotated", "3" * 64, "rotated")
        assert (await call("rotated", "rotated", rotated))["status"] == "ok"
        assert target.read_text() == "rotated"
        executor = Executor(helper_client=client, enforce_local_ceiling=False)

        async def output(stream, data):
            pass

        args = {"path": str(target), "data": "wire"}
        assert (
            await executor.execute("wire", "FULL_CONTROL", "fs.write", args, output)
        )["error"] == "controller_job_required"
        assert target.read_text() == "rotated"
        kwargs = _job_authorization_kwargs(
            {"controller_job": sign("wire", "4" * 64, "wire")}
        )
        assert (
            await executor.execute(
                "wire", "FULL_CONTROL", "fs.write", args, output, **kwargs
            )
        )["status"] == "ok"
        assert target.read_text() == "wire"
        assert (
            await executor.execute(
                "wire", "FULL_CONTROL", "fs.write", args, output, **kwargs
            )
        )["error"] == denied
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
@pytest.mark.skipif(os.geteuid() != 0, reason="root-owned disposable helper fixture")
async def test_explicit_combined_mode_keeps_two_authorities_separate(tmp_path):
    root = tmp_path / "ledgers"
    root.mkdir(mode=0o700)
    controller_ledger = root / "controller.sqlite"
    owner_ledger = root / "owner.sqlite"
    initialize_ledger(controller_ledger)
    initialize_ledger(owner_ledger)
    controller_key = Ed25519PrivateKey.generate()
    owner_key = Ed25519PrivateKey.generate()
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"fixture-only" * 4)
    secret.chmod(0o640)
    policy = tmp_path / "policy.json"
    sock = tmp_path / "helper.sock"
    grant = {
        "public_key_b64": base64.b64encode(
            controller_key.public_key().public_bytes_raw()
        ).decode(),
        "device_id": "fixture-device",
        "audience": "fixture-controller",
        "grant_id": "a" * 64,
        "ledger_path": str(controller_ledger),
    }
    owner = {
        "public_key_b64": base64.b64encode(
            owner_key.public_key().public_bytes_raw()
        ).decode(),
        "device_id": grant["device_id"],
        "audience": grant["audience"],
        "ledger_path": str(owner_ledger),
    }
    config = {
        "configured_max_permission_profile": "FULL_CONTROL",
        "allowed_helper_uids": [os.getuid()],
        "controller_job_authorization_required": True,
        "controller_job_authorization": grant,
        "combined_owner_controller_authorization_enabled": True,
        "owner_job_authorization": owner,
        "temporary_owner_job_authorization_enabled": True,
    }

    def save():
        policy.write_text(json.dumps(config))

    save()
    client = HelperClient(str(sock), str(secret), timeout=2)
    args = {"command": "true", "timeout_ms": 1000}

    def sign(eid, nonce, use_owner=False):
        now = int(time.time())
        job = {
            "version": 1,
            "device_id": grant["device_id"],
            "audience": grant["audience"],
            "execution_id": eid,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": now + 60,
            "profile": "FULL_CONTROL",
            "tool": "shell.exec",
            "arguments": args,
        }
        payload = json.dumps(job).encode()
        signature = (
            owner_key.sign(DOMAIN + payload)
            if use_owner
            else controller_key.sign(signing_message(grant["grant_id"], payload))
        )
        return {
            "payload_b64": base64.b64encode(payload).decode(),
            "signature_b64": base64.b64encode(signature).decode(),
        }

    async def call(eid, **extra):
        return await client._request(
            {
                "action": "execute",
                "execution_id": eid,
                "permission_profile": "FULL_CONTROL",
                "tool": "shell.exec",
                "arguments": args,
                **extra,
            }
        )

    helper = HelperServer(str(sock), str(secret), str(policy), None)
    server = await asyncio.start_unix_server(helper.handle, path=str(sock))
    try:
        probe = await client.probe()
        assert probe["available"] is True
        assert probe["controller_job_authorization_required"] is True
        assert probe["owner_job_authorization_required"] is True
        assert probe["temporary_owner_job_authorization_enabled"] is True
        delegated = sign("delegated", "1" * 64)
        approved = sign("approved", "2" * 64, use_owner=True)
        assert (await call("unsigned"))["status"] == "error"
        assert (
            await call("delegated", controller_job=delegated, temporary_owner_job=True)
        )["status"] == "error"
        assert (await call("approved", controller_job=approved))["status"] == "error"
        assert (await call("delegated", owner_job=delegated, temporary_owner_job=True))[
            "status"
        ] == "error"
        assert (await call("delegated", controller_job=delegated, owner_job=approved))[
            "status"
        ] == "error"
        assert (await call("delegated", controller_job=delegated))["status"] == "ok"
        assert (await call("approved", owner_job=approved, temporary_owner_job=True))[
            "status"
        ] == "ok"
        assert (await call("delegated", controller_job=delegated))["status"] == "error"
        assert (await call("approved", owner_job=approved, temporary_owner_job=True))[
            "status"
        ] == "error"
        # No implicit override of an existing owner-only local policy.
        config.pop("combined_owner_controller_authorization_enabled")
        save()
        assert (await client.probe())["available"] is False
        assert (await call("unsigned"))["status"] == "error"
        config["combined_owner_controller_authorization_enabled"] = True
        for field, bad in [
            ("public_key_b64", grant["public_key_b64"]),
            ("ledger_path", grant["ledger_path"]),
            ("device_id", "foreign-device"),
        ]:
            old = owner[field]
            owner[field] = bad
            save()
            assert (await client.probe())["available"] is False
            assert (await call("unsigned"))["status"] == "error"
            owner[field] = old
        config["temporary_owner_job_authorization_enabled"] = False
        save()
        fresh_owner = sign("fresh-owner", "3" * 64, use_owner=True)
        assert (
            await call("fresh-owner", owner_job=fresh_owner, temporary_owner_job=True)
        )["status"] == "error"
        assert (
            await call(
                "fresh-controller", controller_job=sign("fresh-controller", "4" * 64)
            )
        )["status"] == "ok"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
@pytest.mark.skipif(os.geteuid() != 0, reason="root-owned disposable helper fixture")
async def test_disposable_current_grant_to_helper_exact_operation(tmp_path):
    """Joined lab path only: no production issuer, key, or dispatch endpoint."""
    from commandcore_server.auth import FULL_SCOPE
    from commandcore_server.controller_issue_policy import (
        ControllerRecipient,
        require_current_controller_grant,
    )
    from commandcore_server.db import Database
    from commandcore_server.models import Principal

    db = Database(str(tmp_path / "server.sqlite"))
    caps = {
        "local_max_permission_profile": "FULL_CONTROL",
        "privileged_helper": True,
        "controller_job_authorization_required": True,
        "remote_jobs_enabled": True,
    }
    dev = db.register_device(
        owner_id="fixture-owner",
        display_name="fixture",
        hostname="fixture",
        platform="Linux",
        architecture="x86_64",
        agent_version="0.9.6",
        agent_protocol_version="1",
        public_key_b64="AA==",
        capabilities=caps,
        auto_approve=True,
    )
    did = dev["device_id"]
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="0.9.6",
        agent_protocol_version="1",
        capabilities=caps,
    )
    assert db.set_permission("fixture-owner", did, "FULL_CONTROL")
    assert db.upsert_device_grant(
        "fixture-owner", did, "fixture-client", "FULL_CONTROL", "fixture-owner"
    )
    recipient = ControllerRecipient(did, "fixture-owner", 1, "https://issuer.example/")
    principal = Principal(
        "fixture-client",
        "fixture-app",
        "oauth2",
        (FULL_SCOPE,),
        recipient.oauth_issuer,
        int(time.time()) + 120,
    )
    directory = tmp_path / "ledger"
    directory.mkdir(mode=0o700)
    ledger = directory / "spent.sqlite"
    initialize_ledger(ledger)
    key = Ed25519PrivateKey.generate()
    grant_id = "c" * 64
    audience = "fixture-controller"
    secret = tmp_path / "helper.key"
    secret.write_bytes(b"fixture-only" * 4)
    secret.chmod(0o640)
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "configured_max_permission_profile": "FULL_CONTROL",
                "allowed_helper_uids": [os.getuid()],
                "controller_job_authorization_required": True,
                "controller_job_authorization": {
                    "public_key_b64": base64.b64encode(
                        key.public_key().public_bytes_raw()
                    ).decode(),
                    "device_id": did,
                    "audience": audience,
                    "grant_id": grant_id,
                    "ledger_path": str(ledger),
                },
            }
        )
    )
    sock = tmp_path / "helper.sock"
    target = tmp_path / "marker"
    helper = HelperServer(str(sock), str(secret), str(policy), None)
    client = HelperClient(str(sock), str(secret), timeout=2)
    executor = Executor(helper_client=client, enforce_local_ceiling=False)

    def fixture_issue(eid, nonce, value):
        now = int(time.time())
        # Test harness only; the production issuer must also serialize
        # authorization and dispatch and protect the signing key.
        with db.lock:
            require_current_controller_grant(db, principal, recipient, now=now)
            job = {
                "version": 1,
                "device_id": did,
                "audience": audience,
                "execution_id": eid,
                "nonce": nonce,
                "issued_at": now,
                "expires_at": now + 30,
                "profile": "FULL_CONTROL",
                "tool": "fs.write",
                "arguments": {"path": str(target), "data": value},
            }
            data = json.dumps(job).encode()
            return {
                "payload_b64": base64.b64encode(data).decode(),
                "signature_b64": base64.b64encode(
                    key.sign(signing_message(grant_id, data))
                ).decode(),
            }

    async def output(stream, data):
        pass

    async def execute(eid, value, proof):
        return await executor.execute(
            eid,
            "FULL_CONTROL",
            "fs.write",
            {"path": str(target), "data": value},
            output,
            **_job_authorization_kwargs({"controller_job": proof}),
        )

    server = await asyncio.start_unix_server(helper.handle, path=str(sock))
    try:
        proof = fixture_issue("first", "1" * 64, "approved")
        assert (await execute("first", "changed", proof))["status"] == "error"
        assert not target.exists()
        assert (await execute("first", "approved", proof))["status"] == "ok"
        assert target.read_text() == "approved"
        assert (await execute("first", "approved", proof))["status"] == "error"
        assert db.upsert_device_grant(
            "fixture-owner", did, "fixture-client", "STANDARD", "fixture-owner"
        )
        with pytest.raises(ValueError):
            fixture_issue("denied", "2" * 64, "denied")
        assert target.read_text() == "approved"
        assert db.revoke_device_grant("fixture-owner", did, "fixture-client")
        with pytest.raises(ValueError):
            fixture_issue("revoked", "3" * 64, "revoked")
        assert target.read_text() == "approved"
    finally:
        server.close()
        await server.wait_closed()
        db.conn.close()
