import base64
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from commandcore_agent.owner_job import DOMAIN, verify_and_consume, verify_job


@pytest.fixture
def fixture():
    key = Ed25519PrivateKey.generate()
    job = {
        "version": 1,
        "device_id": "fixture-device",
        "audience": "fixture-controller",
        "execution_id": "job-1",
        "nonce": "a" * 64,
        "issued_at": 1000,
        "expires_at": 1060,
        "profile": "STANDARD",
        "tool": "fs.write",
        "arguments": {"path": "/fixture", "data": "test", "nested": [1, True]},
    }

    def sign(value):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        return {
            "payload_b64": base64.b64encode(raw).decode(),
            "signature_b64": base64.b64encode(key.sign(DOMAIN + raw)).decode(),
        }

    scope = dict(
        public_key=key.public_key().public_bytes_raw(),
        device_id=job["device_id"],
        audience=job["audience"],
        now=1020,
        maximum_profile="STANDARD",
    )
    return job, sign, scope


def test_exact_payload(fixture):
    job, sign, scope = fixture
    assert verify_job(sign(job), **scope) == job


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_id", "another-device"),
        ("audience", "other-controller"),
        ("profile", "FULL_CONTROL"),
        ("profile", "READ_ONLY"),
        ("tool", "unknown.tool"),
        ("expires_at", 1020),
        ("issued_at", 1030),
        ("expires_at", 1061),
        ("nonce", "not-a-nonce"),
        ("version", True),
        ("arguments", []),
        ("tool", "bad tool"),
        ("arguments", {"x": 1.5}),
        ("arguments", {"x": 2**53}),
    ],
)
def test_valid_signature_cannot_override_local_requirements(fixture, field, value):
    job, sign, scope = fixture
    with pytest.raises(ValueError):
        verify_job(sign(dict(job, **{field: value})), **scope)


def test_controller_cannot_replace_arguments_or_signature(fixture):
    job, sign, scope = fixture
    signed = sign(job)
    changed = sign(dict(job, arguments={"path": "/different"}))
    with pytest.raises(ValueError, match="signature"):
        verify_job(dict(signed, payload_b64=changed["payload_b64"]), **scope)
    with pytest.raises(ValueError):
        verify_job(dict(signed, arguments={"path": "/different"}), **scope)
    attacker = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="signature"):
        verify_job(
            signed, **dict(scope, public_key=attacker.public_key().public_bytes_raw())
        )


def test_duplicate_nested_fields_rejected(fixture):
    job, sign, scope = fixture
    raw = json.dumps(job).replace(
        '"path": "/fixture"', '"path": "/fixture", "path": "/other"'
    )
    with pytest.raises(ValueError):
        verify_job(sign(raw.encode()), **scope)


def test_replay_survives_restart_and_changed_execution_id(fixture, tmp_path):
    job, sign, scope = fixture
    ledger = tmp_path / "spent.sqlite"
    assert verify_and_consume(sign(job), ledger=ledger, **scope) == job
    for other in (job, dict(job, execution_id="job-2"), dict(job, nonce="b" * 64)):
        with pytest.raises(ValueError, match="consumed"):
            verify_and_consume(sign(other), ledger=ledger, **scope)


def test_parallel_replay_consumed_once(fixture, tmp_path):
    job, sign, scope = fixture
    ledger = tmp_path / "spent.sqlite"
    envelope = sign(job)

    def attempt(_):
        try:
            verify_and_consume(envelope, ledger=ledger, **scope)
            return True
        except ValueError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(16))) == 1


def test_shared_owner_job_vectors():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    vectors = json.loads(
        (root / "packages/protocol/owner-job-v1-vectors.json").read_text()
    )
    scope = {
        "public_key": base64.b64decode(vectors["public_key_b64"]),
        "device_id": "fixture-device",
        "audience": "fixture-controller",
        "now": 1020,
        "maximum_profile": "STANDARD",
    }
    for case in vectors["cases"]:
        if case["accept"]:
            assert verify_job(case["envelope"], **scope) == case["expected"]
        else:
            with pytest.raises(ValueError):
                verify_job(case["envelope"], **scope)


@pytest.mark.asyncio
async def test_signed_reference_dispatch_fixture(fixture, tmp_path, monkeypatch):
    from commandcore_agent.executor import Executor

    job, sign, scope = fixture
    target = tmp_path / "fixture.txt"
    target.write_text("initial")
    ledger = tmp_path / "spent.sqlite"
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"configured_max_permission_profile": "STANDARD"}))
    monkeypatch.setenv("COMMANDCORE_AGENT_POLICY", str(policy))
    executor = Executor()
    request = dict(job, arguments={"path": str(target), "data": "approved"})
    approved = sign(request)

    async def output(stream, data):
        raise AssertionError("unexpected output")

    # This adapter is a disposable test fixture, NOT live Agent integration.
    async def dispatch(envelope):
        verified = verify_and_consume(envelope, ledger=ledger, **scope)
        return await executor.execute(
            verified["execution_id"],
            verified["profile"],
            verified["tool"],
            verified["arguments"],
            output,
        )

    forged = dict(
        approved,
        payload_b64=sign(
            dict(request, arguments={"path": str(target), "data": "forged"})
        )["payload_b64"],
    )
    with pytest.raises(ValueError):
        await dispatch(forged)
    assert target.read_text() == "initial"
    assert (await dispatch(approved))["status"] == "ok"
    assert target.read_text() == "approved"
    target.write_text("changed locally")
    with pytest.raises(ValueError, match="consumed"):
        await dispatch(approved)
    assert target.read_text() == "changed locally"
