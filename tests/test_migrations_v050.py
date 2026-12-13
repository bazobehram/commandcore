from __future__ import annotations

import sqlite3

from commandcore_server.db import Database


LEGACY_V04 = """
CREATE TABLE devices (
  id TEXT PRIMARY KEY, display_name TEXT NOT NULL, hostname TEXT NOT NULL,
  platform TEXT NOT NULL, architecture TEXT NOT NULL, agent_version TEXT NOT NULL,
  agent_protocol_version TEXT NOT NULL, public_key_b64 TEXT NOT NULL,
  device_token_hash TEXT NOT NULL, owner_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', last_seen REAL,
  capabilities_json TEXT NOT NULL DEFAULT '{}', permission_profile TEXT NOT NULL DEFAULT 'STANDARD',
  created_at TEXT NOT NULL, approved_at TEXT, revoked_at TEXT, last_ip TEXT,
  tags_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE enrollment_tokens (
  id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, owner_id TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, used_at REAL, canceled_at REAL
);
"""


def test_v04_database_is_adopted_by_numbered_migrations(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_V04)
    conn.execute(
        "INSERT INTO devices VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            "d1",
            "legacy",
            "legacy",
            "Linux",
            "x86_64",
            "0.4.0",
            "1",
            "AAAA",
            "hash",
            "owner",
            "offline",
            None,
            "{}",
            "STANDARD",
            "2026-09-29T00:00:00+00:00",
            "2026-09-29T00:00:00+00:00",
            None,
            None,
            "[]",
        ),
    )
    conn.commit()
    conn.close()

    db = Database(str(path))
    versions = [
        r["version"]
        for r in db.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        )
    ]
    assert versions == list(range(1, 13))
    device = db.get_device("d1")
    assert device is not None
    assert device["key_generation"] == 1
    assert device["key_rotation_pending"] is False


def test_fresh_database_reports_current_migration_version(tmp_path):
    db = Database(str(tmp_path / "fresh.sqlite3"))
    row = db.conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    assert row["v"] == 12


def test_legacy_enrollment_records_are_standard_on_migration(tmp_path):
    from commandcore_server.migrations import (
        migration_006_initial_permission_preference,
    )

    db = Database(str(tmp_path / "existing.sqlite3"))
    db.conn.execute(
        "INSERT INTO pending_enrollments (id,view_hash,poll_hash,code,public_key_b64,metadata_json,created_at,expires_at,status) "
        "VALUES ('old','view','poll','AAAA-AAAA','test-key','{}',0,9999999999,'consumed')"
    )
    db.conn.commit()
    migration_006_initial_permission_preference(db.conn)
    row = db.conn.execute(
        "SELECT desired_initial_profile FROM pending_enrollments WHERE id='old'"
    ).fetchone()
    assert row[0] == "STANDARD"


def test_retire_remote_power_preserves_identity_and_normalizes_suspended(tmp_path):
    from commandcore_server.migrations import migrate

    db = Database(str(tmp_path / "upgrade.sqlite3"))
    db.conn.execute(
        """INSERT INTO devices
           (id,display_name,hostname,platform,architecture,agent_version,
            agent_protocol_version,public_key_b64,device_token_hash,owner_id,
            status,created_at,approved_at)
           VALUES ('fixture','Fixture','fixture','Linux','x86_64','0.9.6',
                   '1','test-key','test-hash','owner','suspended','now','now')"""
    )
    db.conn.execute(
        """INSERT INTO device_power_policies
           (device_id,actor_subject,auto_suspend_enabled,idle_minutes,
            sleep_requested_at,wake_requested_at,recovery_deadline_at,
            auto_attempt_at,updated_at)
           VALUES ('fixture','owner',1,30,1,2,3,4,5)"""
    )
    db.conn.execute("DELETE FROM schema_migrations WHERE version=12")
    db.conn.commit()
    assert migrate(db.conn) == [12]
    device = db.get_device("fixture")
    assert device["status"] == "offline"
    assert device["owner_id"] == "owner"
    assert device["public_key_b64"] == "test-key"
    assert tuple(
        db.conn.execute(
            """SELECT auto_suspend_enabled,sleep_requested_at,wake_requested_at,
           recovery_deadline_at,auto_attempt_at FROM device_power_policies"""
        ).fetchone()
    ) == (0, None, None, None, None)
    db.heartbeat("fixture")
    assert db.get_device("fixture")["status"] == "online"
    db.mark_offline("fixture")
    assert db.get_device("fixture")["status"] == "offline"
    assert migrate(db.conn) == []
