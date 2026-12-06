from __future__ import annotations

import time

import pytest

from commandcore_server.db import Database
from commandcore_server.security import audit_summary


def test_enrollment_token_is_single_use(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    item = db.create_enrollment_token("owner-a", 60)
    assert db.consume_enrollment_token(item["token"]) == "owner-a"
    assert db.consume_enrollment_token(item["token"]) is None


def test_expired_enrollment_token_fails(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    item = db.create_enrollment_token("owner-a", -1)
    assert db.consume_enrollment_token(item["token"]) is None


def _device(db: Database, owner="owner-a"):
    return db.register_device(
        owner_id=owner,
        display_name="test",
        hostname="test",
        platform="Linux",
        architecture="x86_64",
        agent_version="0.1.0",
        agent_protocol_version="1",
        public_key_b64="AAAA",
        capabilities={"filesystem": True, "privileged_helper": False},
        auto_approve=True,
    )


def test_selection_is_owner_scoped(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    d = _device(db)
    s = db.create_selection("owner-a", d["device_id"], 60)
    assert db.resolve_selection("owner-a", s["selection_id"]) == d["device_id"]
    with pytest.raises(KeyError):
        db.resolve_selection("owner-b", s["selection_id"])


def test_full_control_requires_helper(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    d = _device(db)
    with pytest.raises(RuntimeError, match="full_control_requires_privileged_helper"):
        db.set_permission("owner-a", d["device_id"], "FULL_CONTROL")


def test_audit_redacts_secret_fields():
    text = audit_summary(
        {"path": "/tmp/a", "password": "secret", "nested": {"api_token": "abc"}}
    )
    assert "secret" not in text
    assert "abc" not in text
    assert "<redacted>" in text


def test_revoked_device_cannot_resolve(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    d = _device(db)
    assert db.revoke_device("owner-a", d["device_id"])
    with pytest.raises(PermissionError):
        db.resolve_device("owner-a", d["device_id"])


def test_wrong_owner_cannot_resolve_device(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    d = _device(db, owner="owner-a")
    with pytest.raises(KeyError):
        db.resolve_device("owner-b", d["device_id"])


def test_heartbeat_expiration_marks_offline(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    d = _device(db)
    db.mark_online(
        d["device_id"],
        ip="127.0.0.1",
        agent_version="0.1.0",
        capabilities={},
        agent_protocol_version="1",
    )
    assert db.get_device(d["device_id"])["status"] == "online"
    assert db.expire_stale_devices(time.time() + 1) == 1
    assert db.get_device(d["device_id"])["status"] == "offline"


def test_enrollment_token_is_cli_safe(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    token = db.create_enrollment_token("owner", 60)["token"]
    assert token.startswith("ccenr_")
    assert not token.startswith("-")


@pytest.mark.parametrize(
    "resolver_name", ["resolve_device", "resolve_accessible_device"]
)
def test_revoked_name_does_not_shadow_reenrolled_device(tmp_path, resolver_name):
    db = Database(str(tmp_path / "db.sqlite3"))
    resolve = getattr(db, resolver_name)
    retired = _device(db)["device_id"]
    assert db.revoke_device("owner-a", retired)
    with pytest.raises(PermissionError, match="device_revoked"):
        resolve("owner-a", "test")

    current = _device(db)["device_id"]
    foreign = _device(db, owner="owner-b")["device_id"]
    assert resolve("owner-a", "test")["id"] == current
    assert resolve("owner-a", current)["id"] == current
    with pytest.raises(PermissionError, match="device_revoked"):
        resolve("owner-a", retired)
    with pytest.raises(KeyError, match="device_not_found"):
        resolve("owner-a", foreign)
    with pytest.raises(KeyError, match="device_not_found"):
        resolve("owner-a", "missing")

    duplicate = _device(db)["device_id"]
    with pytest.raises(ValueError, match="ambiguous_device_name"):
        resolve("owner-a", "test")
    assert resolve("owner-a", duplicate)["id"] == duplicate
    assert db.revoke_device("owner-a", current)
    assert db.revoke_device("owner-a", duplicate)
    with pytest.raises(PermissionError, match="device_revoked"):
        resolve("owner-a", "test")


def test_granted_name_resolution_ignores_retired_but_preserves_grant_ceiling(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    retired = _device(db)["device_id"]
    assert db.upsert_device_grant("owner-a", retired, "reader", "READ_ONLY", "owner-a")
    assert db.revoke_device("owner-a", retired)
    current = _device(db)["device_id"]
    assert db.upsert_device_grant("owner-a", current, "reader", "READ_ONLY", "owner-a")
    ungranted = _device(db)["device_id"]

    selected = db.resolve_accessible_device("reader", "test")
    assert selected["id"] == current
    assert selected["access_max_permission_profile"] == "READ_ONLY"
    with pytest.raises(PermissionError, match="device_revoked"):
        db.resolve_accessible_device("reader", retired)
    with pytest.raises(KeyError, match="device_not_found"):
        db.resolve_accessible_device("reader", ungranted)
    with pytest.raises(KeyError, match="device_not_found"):
        db.resolve_device("reader", current)

    assert db.upsert_device_grant(
        "owner-a", ungranted, "reader", "READ_ONLY", "owner-a"
    )
    with pytest.raises(ValueError, match="ambiguous_device_name"):
        db.resolve_accessible_device("reader", "test")
