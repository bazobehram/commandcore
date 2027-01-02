import base64
import json
import os
import sqlite3

import pytest
from commandcore_agent.controller_job import signing_message, verify_controller_dispatch
from commandcore_agent.controller_job_guard import authorize_controller_dispatch
from commandcore_agent.owner_job import DOMAIN as OWNER_DOMAIN
from commandcore_agent.owner_job import verify_job
from commandcore_agent.owner_job_guard import initialize_ledger
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.fixture
def sample():
    key = Ed25519PrivateKey.generate()
    job = {
        "version": 1,
        "device_id": "fixture-device",
        "audience": "fixture-controller",
        "execution_id": "job-1",
        "nonce": "a" * 64,
        "issued_at": 1000,
        "expires_at": 1060,
        "profile": "FULL_CONTROL",
        "tool": "shell.exec",
        "arguments": {"command": "id -u", "timeout_ms": 1000},
    }
    scope = {
        "public_key": key.public_key().public_bytes_raw(),
        "grant_id": "b" * 64,
        "device_id": job["device_id"],
        "audience": job["audience"],
        "now": 1020,
        "local_maximum": "FULL_CONTROL",
    }

    def sign(payload, owner=False):
        raw = json.dumps(payload).encode()
        message = (
            OWNER_DOMAIN + raw if owner else signing_message(scope["grant_id"], raw)
        )
        return {
            "payload_b64": base64.b64encode(raw).decode(),
            "signature_b64": base64.b64encode(key.sign(message)).decode(),
        }

    return job, scope, sign


def test_controller_and_owner_signatures_are_not_interchangeable(sample):
    job, scope, sign = sample
    assert verify_controller_dispatch(sign(job), **scope) == job
    with pytest.raises(ValueError, match="signature"):
        verify_controller_dispatch(sign(job, owner=True), **scope)
    with pytest.raises(ValueError, match="signature"):
        verify_job(
            sign(job),
            public_key=scope["public_key"],
            device_id=scope["device_id"],
            audience=scope["audience"],
            now=scope["now"],
            maximum_profile="FULL_CONTROL",
        )


@pytest.mark.parametrize(
    "change",
    [
        {"grant_id": "c" * 64},
        {"local_maximum": "STANDARD"},
        {"local_maximum": "READ_ONLY"},
        {"device_id": "other"},
        {"audience": "other"},
        {"now": 1060},
        {"now": 999},
    ],
)
def test_grant_rotation_revocation_recipient_and_expiry(sample, change):
    job, scope, sign = sample
    with pytest.raises(ValueError):
        verify_controller_dispatch(sign(job), **dict(scope, **change))


def test_assertion_never_authorizes_standard_or_changed_arguments(sample):
    job, scope, sign = sample
    with pytest.raises(ValueError, match="ordinary full control"):
        verify_controller_dispatch(sign(dict(job, profile="STANDARD")), **scope)
    changed = sign(dict(job, arguments={"command": "different", "timeout_ms": 1000}))
    with pytest.raises(ValueError, match="signature"):
        verify_controller_dispatch(
            dict(sign(job), payload_b64=changed["payload_b64"]), **scope
        )


@pytest.mark.skipif(os.geteuid() != 0, reason="root-owned ledger fixture")
def test_protected_guard_consumption_and_strict_mode_separation(
    sample, tmp_path, monkeypatch
):
    job, scope, sign = sample
    monkeypatch.setattr(
        "commandcore_agent.controller_job_guard.time.time", lambda: 1020
    )
    tmp_path.chmod(0o700)
    ledger = tmp_path / "spent.sqlite"
    initialize_ledger(ledger)
    policy = {
        "configured_max_permission_profile": "FULL_CONTROL",
        "controller_job_authorization_required": True,
        "controller_job_authorization": {
            "public_key_b64": base64.b64encode(scope["public_key"]).decode(),
            "device_id": scope["device_id"],
            "audience": scope["audience"],
            "grant_id": scope["grant_id"],
            "ledger_path": str(ledger),
        },
    }
    request = {
        "permission_profile": "FULL_CONTROL",
        "execution_id": job["execution_id"],
        "tool": job["tool"],
        "arguments": job["arguments"],
        "controller_job": sign(job),
    }
    for bad in (
        dict(request, temporary_owner_job=True),
        dict(request, permission_profile="STANDARD"),
        dict(request, owner_job=sign(job, owner=True)),
        dict(request, arguments={"command": "different", "timeout_ms": 1000}),
        dict(request, controller_job=None),
    ):
        with pytest.raises(ValueError):
            authorize_controller_dispatch(policy, bad)
    with pytest.raises(ValueError):
        authorize_controller_dispatch(dict(policy, owner_job_authorization={}), request)
    assert authorize_controller_dispatch(policy, request) == job
    with pytest.raises(sqlite3.IntegrityError):
        authorize_controller_dispatch(policy, request)
