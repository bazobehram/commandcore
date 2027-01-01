"""Durability, confidentiality and exact one-use proposal semantics."""

import base64
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import uuid

import pytest
from commandcore_server.config import Settings
from commandcore_server.owner_job_durable import (
    ProposalStoreUnavailable,
    SQLiteOwnerJobProposals,
    build_owner_job_proposals,
    load_queue_key,
)
from commandcore_server.owner_job_proposals import MAX_PENDING, MAX_TERMINAL

KEY = bytes(range(32))
DEVICE = str(uuid.uuid4())
AUDIENCE = "https://fixture.invalid"
SECRET = "fixture_sensitive_command_7e6d"
NOW = 1000


@pytest.fixture
def path(tmp_path):
    tmp_path.chmod(0o700)
    return tmp_path / "queue.sqlite3"


def make(store, **overrides):
    return store.create(
        **(
            {
                "owner": "alice",
                "requester_client": "agent",
                "approver_client": "phone",
                "device_id": DEVICE,
                "audience": AUDIENCE,
                "arguments": {"command": SECRET, "timeout_ms": 1000},
                "now": NOW,
            }
            | overrides
        )
    )


def signed(p, **changes):
    return {
        "execution_id": p["execution_id"],
        "device_id": p["device_id"],
        "audience": p["audience"],
        "tool": "shell.exec",
        "profile": "FULL_CONTROL",
        "arguments": p["arguments"],
        "issued_at": NOW,
        "expires_at": NOW + 60,
    } | changes


def status(store, p, now=NOW):
    return store.requester_status(
        owner="alice", requester_client="agent", execution_id=p["execution_id"], now=now
    )


def consume(store, p, **changes):
    return store.consume(
        owner="alice", approver_client="phone", job=signed(p, **changes), now=NOW
    )


def rows(path, sql, params=()):
    with sqlite3.connect(path) as conn:
        return conn.execute(sql, params).fetchall()


def test_restart_pending_and_encrypted_at_rest(path):
    a = SQLiteOwnerJobProposals(path, KEY)
    p = make(a)
    assert path.stat().st_mode & 0o777 == 0o600
    nonce, cipher = rows(path, "SELECT nonce,ciphertext FROM proposals")[0]
    assert len(nonce) == 12 and SECRET.encode() not in cipher
    assert SECRET.encode() not in path.read_bytes()
    b = SQLiteOwnerJobProposals(path, KEY)
    assert (
        b.preview(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=NOW,
        )
        == p
    )
    assert status(b, p)["status"] == "pending"
    consume(b, p)
    c = SQLiteOwnerJobProposals(path, KEY)
    assert status(c, p) == {"execution_id": p["execution_id"], "status": "submitted"}
    assert rows(
        path,
        "SELECT approver_client,device_id,audience,nonce,ciphertext,state FROM proposals",
    ) == [(None, None, None, None, None, "submitted")]
    with pytest.raises(ValueError):
        consume(c, p)


def test_wrong_key_or_existing_controller_db_fails_closed(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    make(store)
    with pytest.raises(ProposalStoreUnavailable):
        SQLiteOwnerJobProposals(path, b"x" * 32)
    other = path.with_name("controller.sqlite3")
    with sqlite3.connect(other) as c:
        c.execute("CREATE TABLE devices(id TEXT)")
    other.chmod(0o600)
    with pytest.raises(ProposalStoreUnavailable):
        SQLiteOwnerJobProposals(other, KEY)
    assert rows(other, "SELECT name FROM sqlite_master WHERE type='table'") == [
        ("devices",)
    ]


@pytest.mark.parametrize(
    "column,value",
    [
        ("ciphertext", b"tamper"),
        ("nonce", b"x" * 12),
        ("audience", "https://other.invalid"),
        ("expires_at", 1400),
        ("device_id", str(uuid.uuid4())),
    ],
)
def test_authenticated_metadata_and_ciphertext(path, column, value):
    store = SQLiteOwnerJobProposals(path, KEY)
    p = make(store)
    with sqlite3.connect(path) as c:
        c.execute(
            "UPDATE proposals SET " + column + "=? WHERE execution_id=?",
            (value, p["execution_id"]),
        )
    with pytest.raises(ProposalStoreUnavailable):
        store.preview(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=NOW,
        )
    with pytest.raises(ProposalStoreUnavailable):
        status(store, p)


def test_tenant_and_exact_operation_isolation(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    p = make(store)
    for owner, client in (("bob", "phone"), ("alice", "agent")):
        with pytest.raises(ValueError):
            store.preview(
                owner=owner,
                approver_client=client,
                execution_id=p["execution_id"],
                now=NOW,
            )
        with pytest.raises(ValueError):
            store.consume(owner=owner, approver_client=client, job=signed(p), now=NOW)
    for changes in (
        {"arguments": {"command": "different", "timeout_ms": 1000}},
        {"device_id": str(uuid.uuid4())},
        {"profile": "STANDARD"},
        {"issued_at": NOW + 1},
        {"tool": "process.start"},
        {"audience": "https://other.invalid"},
    ):
        with pytest.raises(ValueError):
            consume(store, p, **changes)
    assert status(store, p)["status"] == "pending"


def test_proposal_deadline_caps_signature(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    p = make(store)
    # Owner signs just before the deadline but asks for a later local validity.
    with pytest.raises(ValueError):
        store.consume(
            owner="alice",
            approver_client="phone",
            job=signed(p, issued_at=1299, expires_at=1359),
            now=1299,
        )
    store.consume(
        owner="alice",
        approver_client="phone",
        job=signed(p, issued_at=1299, expires_at=1300),
        now=1299,
    )


def test_concurrent_consumption_across_connections_and_restart(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    p = make(store)

    def claim(_):
        try:
            consume(SQLiteOwnerJobProposals(path, KEY), p)
            return True
        except ValueError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(claim, range(16))) == 1
    assert status(SQLiteOwnerJobProposals(path, KEY), p)["status"] == "submitted"


def test_clock_rollback_does_not_revive_expired_proposal(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    p = make(store)
    with pytest.raises(ValueError):
        store.preview(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=1300,
        )
    reopened = SQLiteOwnerJobProposals(path, KEY)
    assert status(reopened, p, NOW)["status"] == "expired"
    with pytest.raises(ValueError):
        consume(reopened, p)
    reopened.sweep(now=1601)
    with pytest.raises(ValueError):
        status(reopened, p, 1601)


def test_queue_and_terminal_bounds_across_instances(path):
    store = SQLiteOwnerJobProposals(path, KEY)
    entries = [make(store) for _ in range(MAX_PENDING)]
    with pytest.raises(ValueError):
        make(SQLiteOwnerJobProposals(path, KEY))
    for p in entries:
        store.deny(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=NOW,
        )
    for _ in range(MAX_TERMINAL + 3):
        p = make(store)
        store.deny(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=NOW,
        )
    assert (
        rows(path, "SELECT COUNT(*) FROM proposals WHERE state!='pending'")[0][0]
        == MAX_TERMINAL
    )
    assert (
        rows(path, "SELECT COUNT(*) FROM proposals WHERE ciphertext IS NOT NULL")[0][0]
        == 0
    )


def test_key_file_and_storage_permissions(path):
    key_file = path.with_name("key")
    key_file.write_bytes(base64.b64encode(KEY) + b"\n")
    key_file.chmod(0o600)
    assert load_queue_key(str(key_file)) == KEY
    key_file.chmod(0o644)
    with pytest.raises(ProposalStoreUnavailable):
        load_queue_key(str(key_file))
    key_file.chmod(0o600)
    link = path.with_name("link")
    link.symlink_to(key_file)
    with pytest.raises(ProposalStoreUnavailable):
        load_queue_key(str(link))
    link.unlink()
    os.link(key_file, link)
    with pytest.raises(ProposalStoreUnavailable):
        load_queue_key(str(key_file))
    link.unlink()
    path.symlink_to(key_file)
    with pytest.raises(ProposalStoreUnavailable):
        SQLiteOwnerJobProposals(path, KEY)


def test_disabled_factory_never_reads_key_and_enabled_requires_separate_store(path):
    settings = Settings(
        owner_job_temporary_pilot_enabled=False,
        owner_job_queue_db_path=str(path),
        owner_job_queue_key_file="/missing/key",
    )
    assert build_owner_job_proposals(settings) is None
    with pytest.raises(ProposalStoreUnavailable):
        build_owner_job_proposals(
            replace(settings, owner_job_temporary_pilot_enabled=True)
        )
    keyfile = path.with_name("key")
    keyfile.write_bytes(base64.b64encode(KEY))
    keyfile.chmod(0o600)
    valid = replace(
        settings,
        owner_job_temporary_pilot_enabled=True,
        owner_job_queue_key_file=str(keyfile),
    )
    with pytest.raises(ProposalStoreUnavailable):
        build_owner_job_proposals(replace(valid, db_path=str(path)))
    assert isinstance(build_owner_job_proposals(valid), SQLiteOwnerJobProposals)


def test_configured_scope_change_refuses_old_pending_queue(path):
    a = SQLiteOwnerJobProposals(path, KEY, binding=b"issuer-one:device-one")
    make(a)
    with pytest.raises(ProposalStoreUnavailable):
        SQLiteOwnerJobProposals(path, KEY, binding=b"issuer-one:device-two")
    assert SQLiteOwnerJobProposals(path, KEY, binding=b"issuer-one:device-one")


def test_factory_binds_existing_queue_to_exact_config(path):
    keyfile = path.with_name("key")
    keyfile.write_bytes(base64.b64encode(KEY))
    keyfile.chmod(0o600)
    settings = Settings(
        owner_job_temporary_pilot_enabled=True,
        owner_job_queue_db_path=str(path),
        owner_job_queue_key_file=str(keyfile),
        owner_job_pilot_subject="alice",
        owner_job_pilot_device_id=DEVICE,
    )
    assert build_owner_job_proposals(settings)
    with pytest.raises(ProposalStoreUnavailable):
        build_owner_job_proposals(replace(settings, owner_job_pilot_subject="bob"))
