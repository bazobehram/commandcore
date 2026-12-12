from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .migrations import migrate
from .security import new_token, token_hash

PROFILE_RANK = {"READ_ONLY": 0, "STANDARD": 1, "FULL_CONTROL": 2}


def local_max_profile(capabilities: dict[str, Any]) -> str:
    value = str(capabilities.get("local_max_permission_profile", "STANDARD")).upper()
    if value not in PROFILE_RANK:
        value = "STANDARD"
    if value == "FULL_CONTROL" and not bool(
        capabilities.get("privileged_helper", False)
    ):
        return "STANDARD"
    return value


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


class Database:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._migrate()
        self.recover_incomplete_jobs()

    def _migrate(self) -> None:
        with self.lock:
            migrate(self.conn)

    def save_activity(self, event: dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO activity_events VALUES(?,?,?,?)",
                (
                    event["execution_id"],
                    event["device_id"],
                    event["started_at"],
                    json.dumps(event, separators=(",", ":")),
                ),
            )
            self.conn.execute(
                "DELETE FROM activity_events WHERE started_at < ?",
                (time.time() - 30 * 86400,),
            )
            self.conn.execute(
                "DELETE FROM activity_events WHERE execution_id NOT IN (SELECT execution_id FROM activity_events ORDER BY started_at DESC LIMIT 10000)"
            )
            self.conn.commit()

    def list_activity(
        self, device_id: str, limit: int = 100, *, owner_id: str | None = None
    ) -> list[dict[str, Any]]:
        # Device access is not ownership of another user's execution history.
        # Unattributed legacy/connection events fail closed in account views.
        query = "SELECT a.event_json FROM activity_events a"
        params: list[Any] = [device_id]
        if owner_id is not None:
            query += " JOIN jobs j ON j.execution_id=a.execution_id"
        query += " WHERE a.device_id=?"
        if owner_id is not None:
            query += " AND j.owner_id=? AND j.device_id=a.device_id"
            params.append(owner_id)
        query += " ORDER BY a.started_at DESC LIMIT ?"
        params.append(max(1, min(limit, 250)))
        with self.lock:
            rows = self.conn.execute(query, params).fetchall()
        return [json.loads(row[0]) for row in rows]

    def create_enrollment_token(
        self, owner_id: str, ttl_seconds: int
    ) -> dict[str, Any]:
        # Prefix avoids a URL-safe token beginning with '-' being interpreted
        # as an argparse option by `commandcore-agent enroll <token>`.
        raw = "ccenr_" + new_token(32)
        token_id = str(uuid.uuid4())
        now = time.time()
        with self.lock:
            self.conn.execute(
                "INSERT INTO enrollment_tokens(id, token_hash, owner_id, created_at, expires_at) VALUES(?,?,?,?,?)",
                (token_id, token_hash(raw), owner_id, now, now + ttl_seconds),
            )
            self.conn.commit()
        return {"id": token_id, "token": raw, "expires_at": now + ttl_seconds}

    def consume_enrollment_token(self, raw: str) -> str | None:
        digest = token_hash(raw)
        now = time.time()
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            row = self.conn.execute(
                "SELECT * FROM enrollment_tokens WHERE token_hash=?", (digest,)
            ).fetchone()
            if (
                not row
                or row["used_at"] is not None
                or row["canceled_at"] is not None
                or row["expires_at"] < now
            ):
                self.conn.rollback()
                return None
            self.conn.execute(
                "UPDATE enrollment_tokens SET used_at=? WHERE id=?", (now, row["id"])
            )
            self.conn.commit()
            return str(row["owner_id"])

    def list_enrollment_tokens(
        self, owner_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        now = time.time()
        with self.lock:
            rows = self.conn.execute(
                "SELECT id,created_at,expires_at,used_at,canceled_at FROM enrollment_tokens WHERE owner_id=? ORDER BY created_at DESC LIMIT ?",
                (owner_id, limit),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            if item["used_at"] is not None:
                item["status"] = "used"
            elif item["canceled_at"] is not None:
                item["status"] = "canceled"
            elif item["expires_at"] < now:
                item["status"] = "expired"
            else:
                item["status"] = "active"
            out.append(item)
        return out

    def cancel_enrollment_token(self, owner_id: str, token_id: str) -> bool:
        now = time.time()
        with self.lock:
            cur = self.conn.execute(
                "UPDATE enrollment_tokens SET canceled_at=? WHERE id=? AND owner_id=? AND used_at IS NULL AND canceled_at IS NULL AND expires_at>=?",
                (now, token_id, owner_id, now),
            )
            self.conn.commit()
            return cur.rowcount == 1

    def register_device(
        self,
        *,
        owner_id: str,
        display_name: str,
        hostname: str,
        platform: str,
        architecture: str,
        agent_version: str,
        agent_protocol_version: str,
        public_key_b64: str,
        capabilities: dict[str, Any],
        auto_approve: bool = False,
    ) -> dict[str, Any]:
        device_id = str(uuid.uuid4())
        raw_device_token = new_token(40)
        created = now_iso()
        status = "offline" if auto_approve else "pending"
        approved_at = created if auto_approve else None
        with self.lock:
            self.conn.execute(
                """INSERT INTO devices(id,display_name,hostname,platform,architecture,agent_version,
                agent_protocol_version,public_key_b64,device_token_hash,owner_id,status,last_seen,
                capabilities_json,permission_profile,created_at,approved_at,tags_json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    device_id,
                    display_name,
                    hostname,
                    platform,
                    architecture,
                    agent_version,
                    agent_protocol_version,
                    public_key_b64,
                    token_hash(raw_device_token),
                    owner_id,
                    status,
                    None,
                    json.dumps(capabilities),
                    "STANDARD",
                    created,
                    approved_at,
                    "[]",
                ),
            )
            self.conn.commit()
        return {
            "device_id": device_id,
            "device_token": raw_device_token,
            "status": status,
        }

    @staticmethod
    def _device(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if not row:
            return None
        d = dict(row)
        d["capabilities"] = json.loads(d.pop("capabilities_json") or "{}")
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        d.pop("device_token_hash", None)
        d["key_rotation_pending"] = (
            bool(d.get("pending_key_rotation_id"))
            and float(d.get("pending_key_expires_at") or 0) >= time.time()
        )
        # Pending rotation identifiers/keys are internal protocol state, not
        # device-list metadata. Public clients only need generation/status.
        d.pop("pending_public_key_b64", None)
        d.pop("pending_key_rotation_id", None)
        d.pop("pending_key_expires_at", None)
        d.pop("previous_public_key_b64", None)
        return d

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self.lock:
            return self._device(
                self.conn.execute(
                    "SELECT * FROM devices WHERE id=?", (device_id,)
                ).fetchone()
            )

    def get_device_auth_row(self, device_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM devices WHERE id=?", (device_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_devices(self, owner_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM devices WHERE owner_id=? ORDER BY created_at",
                (owner_id,),
            ).fetchall()
        return [self._device(r) for r in rows if r is not None]

    def get_accessible_device(
        self, subject: str, device_id: str
    ) -> dict[str, Any] | None:
        """Return a device visible to subject plus the grant ceiling used for execution."""
        with self.lock:
            row = self.conn.execute(
                """SELECT d.*, g.max_permission_profile AS grant_max_permission_profile
                   FROM devices d
                   LEFT JOIN device_grants g ON g.device_id=d.id AND g.subject=?
                   WHERE d.id=? AND (d.owner_id=? OR g.subject IS NOT NULL)""",
                (subject, device_id, subject),
            ).fetchone()
        if not row:
            return None
        device = self._device(row)
        assert device is not None
        is_owner = device["owner_id"] == subject
        grant_max = (
            "FULL_CONTROL"
            if is_owner
            else str(
                device.pop("grant_max_permission_profile", "READ_ONLY") or "READ_ONLY"
            )
        )
        device.pop("grant_max_permission_profile", None)
        device["access_max_permission_profile"] = grant_max
        device["is_owner"] = is_owner
        return device

    def list_accessible_devices(self, subject: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                """SELECT d.*, g.max_permission_profile AS grant_max_permission_profile
                   FROM devices d
                   LEFT JOIN device_grants g ON g.device_id=d.id AND g.subject=?
                   WHERE d.owner_id=? OR g.subject IS NOT NULL
                   ORDER BY d.created_at""",
                (subject, subject),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            device = self._device(row)
            if device is None:
                continue
            is_owner = device["owner_id"] == subject
            grant_max = (
                "FULL_CONTROL"
                if is_owner
                else str(
                    device.pop("grant_max_permission_profile", "READ_ONLY")
                    or "READ_ONLY"
                )
            )
            device.pop("grant_max_permission_profile", None)
            device["access_max_permission_profile"] = grant_max
            device["is_owner"] = is_owner
            out.append(device)
        return out

    def resolve_accessible_device(self, subject: str, ref: str) -> dict[str, Any]:
        candidates = self.list_accessible_devices(subject)
        exact_id = [d for d in candidates if d["id"] == ref]
        matches = exact_id or [
            d for d in candidates if d["display_name"] == ref or d["hostname"] == ref
        ]
        if not matches:
            raise KeyError("device_not_found")
        # Match devices.list: retired identities must not shadow live names.
        # Exact IDs still take precedence, including revoked IDs (deny).
        matches = [d for d in matches if not d["revoked_at"]]
        if not matches:
            raise PermissionError("device_revoked")
        if len(matches) > 1:
            raise ValueError("ambiguous_device_name")
        return matches[0]

    def upsert_device_grant(
        self,
        owner_id: str,
        device_id: str,
        subject: str,
        max_permission_profile: str,
        created_by: str,
    ) -> bool:
        profile = max_permission_profile.upper()
        if profile not in PROFILE_RANK:
            raise ValueError("invalid_permission_profile")
        if not subject or subject == owner_id:
            raise ValueError("grant_subject_must_be_non_owner")
        with self.lock:
            row = self.conn.execute(
                "SELECT owner_id,revoked_at FROM devices WHERE id=?", (device_id,)
            ).fetchone()
            if not row or row["owner_id"] != owner_id or row["revoked_at"]:
                return False
            self.conn.execute(
                """INSERT INTO device_grants(device_id,subject,max_permission_profile,created_at,created_by)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(device_id,subject) DO UPDATE SET
                     max_permission_profile=excluded.max_permission_profile,
                     created_at=excluded.created_at,
                     created_by=excluded.created_by""",
                (device_id, subject, profile, now_iso(), created_by),
            )
            self.conn.commit()
            return True

    def revoke_device_grant(self, owner_id: str, device_id: str, subject: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                """DELETE FROM device_grants
                   WHERE device_id=? AND subject=?
                   AND EXISTS(SELECT 1 FROM devices d WHERE d.id=device_grants.device_id AND d.owner_id=?)""",
                (device_id, subject, owner_id),
            )
            self.conn.commit()
            return cur.rowcount == 1

    def list_device_grants(self, owner_id: str, device_id: str) -> list[dict[str, Any]]:
        with self.lock:
            owner = self.conn.execute(
                "SELECT 1 FROM devices WHERE id=? AND owner_id=?", (device_id, owner_id)
            ).fetchone()
            if not owner:
                return []
            rows = self.conn.execute(
                "SELECT subject,max_permission_profile,created_at,created_by FROM device_grants WHERE device_id=? ORDER BY subject",
                (device_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def resolve_device(self, owner_id: str, ref: str) -> dict[str, Any]:
        with self.lock:
            exact = self.conn.execute(
                "SELECT * FROM devices WHERE owner_id=? AND id=?", (owner_id, ref)
            ).fetchall()
            if not exact:
                exact = self.conn.execute(
                    "SELECT * FROM devices WHERE owner_id=? AND (display_name=? OR hostname=?)",
                    (owner_id, ref, ref),
                ).fetchall()
        if not exact:
            raise KeyError("device_not_found")
        exact = [row for row in exact if not row["revoked_at"]]
        if not exact:
            raise PermissionError("device_revoked")
        if len(exact) > 1:
            raise ValueError("ambiguous_device_name")
        device = self._device(exact[0])
        assert device is not None
        return device

    def update_device_metadata(
        self,
        owner_id: str,
        device_id: str,
        *,
        display_name: str | None = None,
        tags: list[str] | None = None,
    ) -> bool:
        device = self.get_device(device_id)
        if not device or device["owner_id"] != owner_id or device["revoked_at"]:
            return False
        updates: list[str] = []
        values: list[Any] = []
        if display_name is not None:
            name = display_name.strip()
            if not name or len(name) > 120:
                raise ValueError("invalid_display_name")
            updates.append("display_name=?")
            values.append(name)
        if tags is not None:
            clean = []
            seen = set()
            for tag in tags:
                value = str(tag).strip()
                if not value or len(value) > 40 or value in seen:
                    continue
                seen.add(value)
                clean.append(value)
                if len(clean) >= 20:
                    break
            updates.append("tags_json=?")
            values.append(json.dumps(clean))
        if not updates:
            return True
        values.extend([device_id, owner_id])
        with self.lock:
            cur = self.conn.execute(
                f"UPDATE devices SET {', '.join(updates)} WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                values,
            )
            self.conn.commit()
            return cur.rowcount == 1

    def is_device_manager(self, subject: str, device_id: str) -> bool:
        with self.lock:
            return (
                self.conn.execute(
                    "SELECT 1 FROM device_managers WHERE subject=? AND device_id=?",
                    (subject, device_id),
                ).fetchone()
                is not None
            )

    def wake_discovery(self, owner_id: str, device_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(
                """SELECT x.status, x.source, x.last_attempt_at
                   FROM device_wake_discovery x
                   JOIN devices d ON d.id=x.device_id
                   WHERE d.id=? AND d.owner_id=? AND d.revoked_at IS NULL""",
                (device_id, owner_id),
            ).fetchone()
        return dict(row) if row else None

    def mark_wake_discovery(
        self, device_id: str, status: str, *, source: str = "automatic"
    ) -> None:
        if status not in {
            "configured",
            "no_relay",
            "ambiguous_relay",
            "network_mismatch",
            "unsupported_target",
            "no_interface",
            "not_available",
            "no_permission",
            "probe_failed",
            "manual_required",
        }:
            raise ValueError("invalid_wake_discovery_status")
        if source not in {"automatic", "manual", "user-requested"}:
            raise ValueError("invalid_wake_discovery_source")
        now = time.time()
        with self.lock:
            self.conn.execute(
                """INSERT INTO device_wake_discovery
                   (device_id,last_attempt_at,status,source,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     last_attempt_at=excluded.last_attempt_at,
                     status=excluded.status, source=excluded.source,
                     updated_at=excluded.updated_at""",
                (device_id, now, status, source, now),
            )
            self.conn.commit()

    def claim_wake_discovery(
        self, device_id: str, cooldown_seconds: int = 1800
    ) -> bool:
        """Atomic throttle: prevent concurrent workers reprobing the same target."""
        now = time.time()
        with self.lock:
            row = self.conn.execute(
                "SELECT last_attempt_at FROM device_wake_discovery WHERE device_id=?",
                (device_id,),
            ).fetchone()
            if row and row["last_attempt_at"] > now - cooldown_seconds:
                return False
            cur = self.conn.execute(
                """INSERT INTO device_wake_discovery
                   (device_id,last_attempt_at,status,source,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     last_attempt_at=excluded.last_attempt_at,
                     status=excluded.status,source=excluded.source,
                     updated_at=excluded.updated_at""",
                (device_id, now, "not_available", "automatic", now),
            )
            self.conn.commit()
        return cur.rowcount > 0

    def discovery_candidates(self, limit: int = 8) -> list[dict[str, str]]:
        """Only same-manager, mutually granted online pairs; no cross-account mixing."""
        with self.lock:
            rows = self.conn.execute(
                """SELECT DISTINCT t.id AS target_id, t.owner_id, m.subject
                   FROM devices t
                   JOIN device_managers m ON m.device_id=t.id
                   JOIN device_grants g ON g.device_id=t.id AND g.subject=m.subject
                   LEFT JOIN device_wake_configs w ON w.device_id=t.id
                   LEFT JOIN device_wake_discovery x ON x.device_id=t.id
                   WHERE w.device_id IS NULL AND t.revoked_at IS NULL
                     AND t.status='online' AND t.permission_profile != 'READ_ONLY'
                     AND g.max_permission_profile != 'READ_ONLY'
                     AND (LOWER(t.platform) LIKE '%linux%' OR LOWER(t.platform) LIKE '%win%')
                     AND (x.last_attempt_at IS NULL OR x.last_attempt_at<?)
                     AND EXISTS (
                       SELECT 1 FROM devices relay
                       JOIN device_managers rm ON rm.device_id=relay.id
                       JOIN device_grants rg ON rg.device_id=relay.id AND rg.subject=m.subject
                       WHERE relay.id!=t.id AND relay.owner_id=t.owner_id
                         AND relay.revoked_at IS NULL AND relay.status='online'
                         AND rm.subject=m.subject
                         AND relay.permission_profile != 'READ_ONLY'
                         AND rg.max_permission_profile != 'READ_ONLY'
                         AND (LOWER(relay.platform) LIKE '%linux%' OR LOWER(relay.platform) LIKE '%win%')
                     )
                   ORDER BY COALESCE(x.last_attempt_at,0), t.created_at LIMIT ?""",
                (time.time() - 1800, max(1, min(8, limit))),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_wake_config(self, owner_id: str, device_id: str) -> dict[str, Any] | None:
        """Return wake settings only when the target belongs to this owner."""
        with self.lock:
            row = self.conn.execute(
                """SELECT w.mac_address, w.broadcast_address, w.relay_device_id,
                          w.updated_at
                   FROM device_wake_configs w JOIN devices d ON d.id=w.device_id
                   WHERE d.id=? AND d.owner_id=? AND d.revoked_at IS NULL""",
                (device_id, owner_id),
            ).fetchone()
        return dict(row) if row else None

    def upsert_wake_config(
        self,
        owner_id: str,
        device_id: str,
        *,
        relay_device_id: str,
        mac_address: str,
        broadcast_address: str,
        only_if_unconfigured: bool = False,
    ) -> dict[str, Any]:
        """Both devices must be owned by the same account and not revoked."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT id FROM devices WHERE owner_id=? AND revoked_at IS NULL AND id IN (?, ?)",
                (owner_id, device_id, relay_device_id),
            ).fetchall()
            if device_id == relay_device_id or len(rows) != 2:
                raise ValueError("invalid_wake_relay")
            old_config = self.conn.execute(
                """SELECT relay_device_id, mac_address, broadcast_address
                   FROM device_wake_configs WHERE device_id=?""",
                (device_id,),
            ).fetchone()
            if only_if_unconfigured and old_config is not None:
                raise ValueError("wake_already_configured")
            wake_path_changed = old_config is None or (
                old_config["relay_device_id"] != relay_device_id
                or old_config["mac_address"] != mac_address
                or old_config["broadcast_address"] != broadcast_address
            )
            now = now_iso()
            self.conn.execute(
                """INSERT INTO device_wake_configs
                   (device_id, relay_device_id, mac_address, broadcast_address, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     relay_device_id=excluded.relay_device_id,
                     mac_address=excluded.mac_address,
                     broadcast_address=excluded.broadcast_address,
                     updated_at=excluded.updated_at""",
                (device_id, relay_device_id, mac_address, broadcast_address, now),
            )
            if wake_path_changed:
                # An earlier reconnect proves nothing about a changed relay,
                # destination or NIC. Disable unattended sleep until re-tested.
                self.conn.execute(
                    """UPDATE device_power_policies
                       SET auto_suspend_enabled=0, wake_verified_at=NULL,
                           wake_requested_at=NULL, updated_at=?
                       WHERE device_id=?""",
                    (time.time(), device_id),
                )
            self.conn.commit()
        return {
            "relay_device_id": relay_device_id,
            "mac_address": mac_address,
            "broadcast_address": broadcast_address,
            "updated_at": now,
        }

    def delete_wake_config(self, owner_id: str, device_id: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                """DELETE FROM device_wake_configs
                   WHERE device_id=? AND EXISTS (
                     SELECT 1 FROM devices
                     WHERE id=? AND owner_id=? AND revoked_at IS NULL
                   )""",
                (device_id, device_id, owner_id),
            )
            if cur.rowcount > 0:
                self.conn.execute(
                    """UPDATE device_power_policies
                       SET auto_suspend_enabled=0, wake_verified_at=NULL,
                           wake_requested_at=NULL, updated_at=?
                       WHERE device_id=?""",
                    (time.time(), device_id),
                )
            self.conn.commit()
        return cur.rowcount > 0

    def approve_device(self, owner_id: str, device_id: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                "UPDATE devices SET status='offline', approved_at=? WHERE id=? AND owner_id=? AND revoked_at IS NULL AND approved_at IS NULL",
                (now_iso(), device_id, owner_id),
            )
            self.conn.commit()
            return cur.rowcount == 1

    def revoke_device(self, owner_id: str, device_id: str) -> bool:
        with self.lock:
            cur = self.conn.execute(
                "UPDATE devices SET status='revoked', revoked_at=? WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                (now_iso(), device_id, owner_id),
            )
            self.conn.commit()
            return cur.rowcount == 1

    def rotate_device_token(self, owner_id: str, device_id: str) -> str | None:
        raw = new_token(40)
        with self.lock:
            cur = self.conn.execute(
                "UPDATE devices SET device_token_hash=? WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                (token_hash(raw), device_id, owner_id),
            )
            self.conn.commit()
            return raw if cur.rowcount == 1 else None

    def prepare_device_key_rotation(
        self,
        device_id: str,
        current_public_key_b64: str,
        new_public_key_b64: str,
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        if not new_public_key_b64 or new_public_key_b64 == current_public_key_b64:
            raise ValueError("new_device_key_must_differ")
        rotation_id = str(uuid.uuid4())
        expires_at = time.time() + max(30, min(int(ttl_seconds), 900))
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            row = self.conn.execute(
                "SELECT public_key_b64,revoked_at,key_generation FROM devices WHERE id=?",
                (device_id,),
            ).fetchone()
            if not row or row["revoked_at"] is not None:
                self.conn.rollback()
                raise KeyError("device_not_found_or_revoked")
            if str(row["public_key_b64"]) != current_public_key_b64:
                self.conn.rollback()
                raise PermissionError("active_device_key_changed")
            self.conn.execute(
                """UPDATE devices SET pending_public_key_b64=?,pending_key_rotation_id=?,
                pending_key_expires_at=? WHERE id=?""",
                (new_public_key_b64, rotation_id, expires_at, device_id),
            )
            self.conn.commit()
            return {
                "rotation_id": rotation_id,
                "expires_at": expires_at,
                "key_generation": int(row["key_generation"] or 1),
            }

    def pending_device_key_rotation(self, device_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(
                """SELECT pending_public_key_b64,pending_key_rotation_id,pending_key_expires_at,
                key_generation FROM devices WHERE id=? AND revoked_at IS NULL""",
                (device_id,),
            ).fetchone()
            if not row or not row["pending_key_rotation_id"]:
                return None
            # Expired rotation state is not authority. Clear it eagerly so the
            # panel does not show a permanent pending badge and a reconnecting
            # Agent can safely start a fresh two-key proof.
            if float(row["pending_key_expires_at"] or 0) < time.time():
                self.conn.execute(
                    "UPDATE devices SET pending_public_key_b64=NULL,pending_key_rotation_id=NULL,pending_key_expires_at=NULL WHERE id=?",
                    (device_id,),
                )
                self.conn.commit()
                return None
            return dict(row)

    def confirm_device_key_rotation(
        self, device_id: str, rotation_id: str, expected_new_public_key_b64: str
    ) -> int:
        now = time.time()
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            row = self.conn.execute(
                """SELECT public_key_b64,pending_public_key_b64,pending_key_rotation_id,
                pending_key_expires_at,key_generation,revoked_at FROM devices WHERE id=?""",
                (device_id,),
            ).fetchone()
            if not row or row["revoked_at"] is not None:
                self.conn.rollback()
                raise KeyError("device_not_found_or_revoked")
            if str(row["pending_key_rotation_id"] or "") != rotation_id:
                self.conn.rollback()
                raise PermissionError("key_rotation_not_pending")
            if float(row["pending_key_expires_at"] or 0) < now:
                self.conn.execute(
                    "UPDATE devices SET pending_public_key_b64=NULL,pending_key_rotation_id=NULL,pending_key_expires_at=NULL WHERE id=?",
                    (device_id,),
                )
                self.conn.commit()
                raise TimeoutError("key_rotation_expired")
            if str(row["pending_public_key_b64"] or "") != expected_new_public_key_b64:
                self.conn.rollback()
                raise PermissionError("pending_device_key_mismatch")
            generation = int(row["key_generation"] or 1) + 1
            self.conn.execute(
                """UPDATE devices SET previous_public_key_b64=public_key_b64,
                public_key_b64=pending_public_key_b64,key_generation=?,key_rotated_at=?,
                pending_public_key_b64=NULL,pending_key_rotation_id=NULL,pending_key_expires_at=NULL
                WHERE id=?""",
                (generation, now_iso(), device_id),
            )
            self.conn.commit()
            return generation

    def cancel_device_key_rotation(
        self, device_id: str, rotation_id: str | None = None
    ) -> bool:
        with self.lock:
            if rotation_id:
                cur = self.conn.execute(
                    """UPDATE devices SET pending_public_key_b64=NULL,pending_key_rotation_id=NULL,
                    pending_key_expires_at=NULL WHERE id=? AND pending_key_rotation_id=?""",
                    (device_id, rotation_id),
                )
            else:
                cur = self.conn.execute(
                    """UPDATE devices SET pending_public_key_b64=NULL,pending_key_rotation_id=NULL,
                    pending_key_expires_at=NULL WHERE id=? AND pending_key_rotation_id IS NOT NULL""",
                    (device_id,),
                )
            self.conn.commit()
            return cur.rowcount == 1

    def set_permission(self, owner_id: str, device_id: str, profile: str) -> bool:
        if profile not in PROFILE_RANK:
            raise ValueError("invalid_permission_profile")
        device = self.get_device(device_id)
        if not device or device["owner_id"] != owner_id:
            return False
        max_profile = local_max_profile(device["capabilities"])
        if PROFILE_RANK[profile] > PROFILE_RANK[max_profile]:
            if profile == "FULL_CONTROL" and not bool(
                device["capabilities"].get("privileged_helper", False)
            ):
                raise RuntimeError("full_control_requires_privileged_helper")
            raise RuntimeError(f"permission_exceeds_device_local_max:{max_profile}")
        with self.lock:
            self.conn.execute(
                "UPDATE pending_enrollments SET desired_initial_profile='STANDARD' "
                "WHERE device_id=? AND status='consumed'",
                (device_id,),
            )
            cur = self.conn.execute(
                "UPDATE devices SET permission_profile=? WHERE id=? AND owner_id=?",
                (profile, device_id, owner_id),
            )
            self.conn.commit()
            return cur.rowcount == 1

    def power_policy(self, owner_id: str, device_id: str) -> dict[str, Any]:
        with self.lock:
            row = self.conn.execute(
                """SELECT p.*,d.status AS device_status FROM device_power_policies p JOIN devices d ON d.id=p.device_id
                   WHERE d.id=? AND d.owner_id=? AND d.revoked_at IS NULL""",
                (device_id, owner_id),
            ).fetchone()
        transition = None
        now = time.time()
        if row:
            sleep_at = row["sleep_requested_at"]
            wake_at = row["wake_requested_at"]
            if (
                row["device_status"] == "online"
                and sleep_at
                and 0 <= now - sleep_at <= 90
            ):
                transition = "suspending"
            elif row["device_status"] in {"suspended", "offline"} and wake_at:
                transition = (
                    "waking" if 0 <= now - wake_at <= 240 else "wake_unconfirmed"
                )
        return {
            "transition_state": transition,
            "recovery_deadline_at": row["recovery_deadline_at"] if row else None,
            "last_wake_outcome": row["last_wake_outcome"] if row else None,
            "auto_suspend_enabled": bool(row["auto_suspend_enabled"]) if row else False,
            "idle_minutes": int(row["idle_minutes"]) if row else 30,
            "wake_verified_at": float(row["wake_verified_at"])
            if row and row["wake_verified_at"]
            else None,
            "updated_at": float(row["updated_at"]) if row else None,
        }

    def set_power_policy(
        self,
        owner_id: str,
        device_id: str,
        actor_subject: str,
        *,
        enabled: bool,
        idle_minutes: int,
    ) -> dict[str, Any]:
        if (
            type(enabled) is not bool
            or type(idle_minutes) is not int
            or not 15 <= idle_minutes <= 240
        ):
            raise ValueError("invalid_power_policy")
        with self.lock:
            row = self.conn.execute(
                "SELECT 1 FROM devices WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                (device_id, owner_id),
            ).fetchone()
            if not row:
                raise ValueError("device_not_found")
            self.conn.execute(
                """INSERT INTO device_power_policies
                   (device_id,actor_subject,auto_suspend_enabled,idle_minutes,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     actor_subject=excluded.actor_subject,
                     auto_suspend_enabled=excluded.auto_suspend_enabled,
                     idle_minutes=excluded.idle_minutes,
                     updated_at=excluded.updated_at""",
                (device_id, actor_subject, int(enabled), idle_minutes, time.time()),
            )
            self.conn.commit()
        return self.power_policy(owner_id, device_id)

    def note_sleep_requested(
        self,
        device_id: str,
        actor_subject: str,
        *,
        recovery_deadline_at: float | None = None,
    ) -> None:
        now = time.time()
        with self.lock:
            self.conn.execute(
                """INSERT INTO device_power_policies
                   (device_id,actor_subject,sleep_requested_at,recovery_deadline_at,updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     sleep_requested_at=excluded.sleep_requested_at,
                     recovery_deadline_at=excluded.recovery_deadline_at,
                     wake_requested_at=NULL,
                     last_wake_outcome=NULL,
                     auto_suspend_enabled=CASE WHEN excluded.recovery_deadline_at IS NOT NULL
                         THEN 0 ELSE auto_suspend_enabled END,
                     wake_verified_at=CASE WHEN excluded.recovery_deadline_at IS NOT NULL
                         THEN NULL ELSE wake_verified_at END,
                     updated_at=excluded.updated_at""",
                (device_id, actor_subject, now, recovery_deadline_at, now),
            )
            self.conn.commit()

    def note_wake_packet(
        self, device_id: str, actor_subject: str = "wake-request"
    ) -> None:
        """Record a wake attempt even before a device has a saved sleep policy."""
        now = time.time()
        with self.lock:
            self.conn.execute(
                """INSERT INTO device_power_policies
                   (device_id, actor_subject, wake_requested_at, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     wake_requested_at=excluded.wake_requested_at,
                     updated_at=excluded.updated_at""",
                (device_id, actor_subject, now, now),
            )
            self.conn.commit()

    def recent_device_jobs(self, device_id: str, since_epoch: float) -> bool:
        with self.lock:
            return (
                self.conn.execute(
                    """SELECT 1 FROM jobs WHERE device_id=?
                   AND (status='running' OR created_at>?) LIMIT 1""",
                    (device_id, since_epoch),
                ).fetchone()
                is not None
            )

    def enabled_power_policies(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                """SELECT p.device_id,p.actor_subject,p.idle_minutes,p.auto_attempt_at,
                          p.updated_at,d.owner_id,d.status,d.platform
                   FROM device_power_policies p JOIN devices d ON d.id=p.device_id
                   WHERE p.auto_suspend_enabled=1 AND d.revoked_at IS NULL
                     AND d.status='online'""",
            ).fetchall()
        return [dict(row) for row in rows]

    def claim_auto_suspend(self, device_id: str, idle_minutes: int) -> bool:
        now = time.time()
        with self.lock:
            cur = self.conn.execute(
                """UPDATE device_power_policies SET auto_attempt_at=?,updated_at=?
                   WHERE device_id=? AND auto_suspend_enabled=1
                     AND (auto_attempt_at IS NULL OR auto_attempt_at<?)""",
                (now, now, device_id, now - max(600, idle_minutes * 60)),
            )
            self.conn.commit()
        return cur.rowcount == 1

    def device_has_running_jobs(self, device_id: str) -> bool:
        with self.lock:
            return (
                self.conn.execute(
                    "SELECT 1 FROM jobs WHERE device_id=? AND status='running' LIMIT 1",
                    (device_id,),
                ).fetchone()
                is not None
            )

    def _sleep_transition(self, device_id: str) -> str:
        row = self.conn.execute(
            "SELECT sleep_requested_at FROM device_power_policies WHERE device_id=?",
            (device_id,),
        ).fetchone()
        if (
            row
            and row["sleep_requested_at"]
            and time.time() - row["sleep_requested_at"] <= 90
        ):
            return "suspended"
        return "offline"

    def mark_online(
        self,
        device_id: str,
        *,
        ip: str | None,
        agent_version: str,
        capabilities: dict[str, Any],
        agent_protocol_version: str,
    ) -> None:
        with self.lock:
            old_state = self.conn.execute(
                "SELECT status FROM devices WHERE id=?", (device_id,)
            ).fetchone()
            if old_state:
                self._record_power_reconnect(device_id, old_state["status"])
            self.conn.execute(
                """UPDATE devices SET status='online',last_seen=?,last_ip=?,agent_version=?,
                capabilities_json=?,agent_protocol_version=? WHERE id=? AND revoked_at IS NULL""",
                (
                    time.time(),
                    ip,
                    agent_version,
                    json.dumps(capabilities),
                    agent_protocol_version,
                    device_id,
                ),
            )
            self.conn.commit()

    def update_runtime_capabilities(
        self, device_id: str, capabilities: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        """Persist dynamic Agent capabilities and enforce the device-local ceiling.

        Returns (old_profile, new_profile) only when the server-side profile had
        to be reduced. A device can always locally remove authority immediately;
        increasing authority still requires an explicit operator action.
        """
        max_profile = local_max_profile(capabilities)
        with self.lock:
            row = self.conn.execute(
                "SELECT permission_profile FROM devices WHERE id=? AND revoked_at IS NULL",
                (device_id,),
            ).fetchone()
            if not row:
                return None, None
            current = str(row["permission_profile"])
            new_profile = current
            if PROFILE_RANK.get(current, 1) > PROFILE_RANK[max_profile]:
                new_profile = max_profile
            # First-install FULL_CONTROL is a one-shot decision explicitly
            # approved by the account reviewer with commandcore:full. The
            # Agent's initial enrollment remains STANDARD; promotion only
            # occurs after authenticated runtime capabilities report a healthy
            # local privileged helper and the server/grant are still STANDARD.
            if max_profile == "FULL_CONTROL" and current == "STANDARD":
                consent = self.conn.execute(
                    "SELECT pe.id,pe.grant_subject FROM pending_enrollments pe "
                    "JOIN device_grants g ON g.device_id=pe.device_id "
                    "AND g.subject=pe.grant_subject "
                    "WHERE pe.device_id=? AND pe.status='consumed' "
                    "AND pe.desired_initial_profile='FULL_CONTROL' "
                    "AND pe.grant_subject IS NOT NULL "
                    "AND g.max_permission_profile='STANDARD' "
                    "AND pe.created_at>? ORDER BY pe.created_at DESC LIMIT 1",
                    (device_id, time.time() - 86400),
                ).fetchone()
                if consent:
                    new_profile = "FULL_CONTROL"
                    self.conn.execute(
                        "UPDATE device_grants SET max_permission_profile='FULL_CONTROL' "
                        "WHERE device_id=? AND subject=? AND max_permission_profile='STANDARD'",
                        (device_id, consent["grant_subject"]),
                    )
                    self.conn.execute(
                        "UPDATE pending_enrollments SET desired_initial_profile='STANDARD' "
                        "WHERE id=?",
                        (consent["id"],),
                    )
            self.conn.execute(
                "UPDATE devices SET last_seen=?,capabilities_json=?,permission_profile=? WHERE id=? AND status='online' AND revoked_at IS NULL",
                (time.time(), json.dumps(capabilities), new_profile, device_id),
            )
            self.conn.commit()
        return (current, new_profile) if current != new_profile else (None, None)

    def _record_power_reconnect(self, device_id: str, previous: str) -> None:
        """Consume one cycle; late/fallback recovery never qualifies as network wake."""
        if previous not in {"suspended", "offline"}:
            return
        row = self.conn.execute(
            """SELECT sleep_requested_at,wake_requested_at,recovery_deadline_at
               FROM device_power_policies WHERE device_id=?""",
            (device_id,),
        ).fetchone()
        if not row:
            return
        now = time.time()
        sleep_at, wake_at, deadline = row
        # Leave a margin for clock skew and scheduling uncertainty at the timer edge.
        before_fallback = deadline is None or now < deadline - 15
        verified = bool(
            previous == "suspended"
            and sleep_at is not None
            and wake_at is not None
            and wake_at >= sleep_at
            and 0 <= now - wake_at <= 240
            and before_fallback
        )
        outcome = (
            "network_reconnect_observed"
            if verified
            else "fallback_or_late_reconnect"
            if deadline is not None and not before_fallback
            else "reconnected_without_wake_proof"
        )
        self.conn.execute(
            """UPDATE device_power_policies SET
               wake_verified_at=CASE WHEN ? THEN ? ELSE wake_verified_at END,
               last_wake_outcome=?, sleep_requested_at=NULL, wake_requested_at=NULL,
               recovery_deadline_at=NULL, updated_at=?
               WHERE device_id=?""",
            (int(verified), now, outcome, now, device_id),
        )

    def heartbeat(self, device_id: str) -> None:
        with self.lock:
            row = self.conn.execute(
                "SELECT status FROM devices WHERE id=? AND approved_at IS NOT NULL AND revoked_at IS NULL",
                (device_id,),
            ).fetchone()
            if row:
                self._record_power_reconnect(device_id, row["status"])
            self.conn.execute(
                "UPDATE devices SET status='online',last_seen=? WHERE id=? AND approved_at IS NOT NULL AND revoked_at IS NULL",
                (time.time(), device_id),
            )
            self.conn.commit()

    def mark_offline(self, device_id: str) -> None:
        with self.lock:
            next_state = self._sleep_transition(device_id)
            self.conn.execute(
                "UPDATE devices SET status=? WHERE id=? AND status='online'",
                (next_state, device_id),
            )
            self.conn.commit()

    def expire_stale_devices(self, cutoff_epoch: float) -> int:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id FROM devices WHERE status='online' AND (last_seen IS NULL OR last_seen<?)",
                (cutoff_epoch,),
            ).fetchall()
            for row in rows:
                self.conn.execute(
                    "UPDATE devices SET status=? WHERE id=? AND status='online'",
                    (self._sleep_transition(row["id"]), row["id"]),
                )
            self.conn.commit()
            return len(rows)

    def create_selection(
        self, owner_id: str, device_id: str, ttl_seconds: int
    ) -> dict[str, Any]:
        selection_id = str(uuid.uuid4())
        now = time.time()
        with self.lock:
            self.conn.execute(
                "INSERT INTO selections(id,owner_id,device_id,created_at,expires_at) VALUES(?,?,?,?,?)",
                (selection_id, owner_id, device_id, now, now + ttl_seconds),
            )
            self.conn.commit()
        return {
            "selection_id": selection_id,
            "device_id": device_id,
            "expires_at": now + ttl_seconds,
        }

    def resolve_selection(self, owner_id: str, selection_id: str) -> str:
        now = time.time()
        with self.lock:
            row = self.conn.execute(
                "SELECT device_id FROM selections WHERE id=? AND owner_id=? AND expires_at>=?",
                (selection_id, owner_id, now),
            ).fetchone()
        if not row:
            raise KeyError("selection_not_found_or_expired")
        return str(row["device_id"])

    def recover_incomplete_jobs(self) -> int:
        """Mark jobs left running by a previous server process as interrupted.

        CommandCore cannot safely assume a pre-restart in-flight command is still
        controllable, so it never presents those rows as live after restart.
        """
        with self.lock:
            for row in self.conn.execute(
                "SELECT execution_id,event_json FROM activity_events"
            ).fetchall():
                event = json.loads(row["event_json"])
                if event.get("status") == "running":
                    event.update(
                        status="interrupted",
                        completed_at=time.time(),
                        duration_ms=max(
                            0, int((time.time() - event["started_at"]) * 1000)
                        ),
                        result_summary="Control plane restarted; local job state can be queried after reconnect",
                    )
                    self.conn.execute(
                        "UPDATE activity_events SET event_json=? WHERE execution_id=?",
                        (json.dumps(event), row["execution_id"]),
                    )
            cur = self.conn.execute(
                "UPDATE jobs SET status='interrupted',completed_at=?,error='control plane restarted while job was running' WHERE status='running'",
                (time.time(),),
            )
            self.conn.commit()
            return cur.rowcount

    def create_job(
        self, execution_id: str, owner_id: str, device_id: str, tool: str
    ) -> None:
        with self.lock, self.conn:
            self.conn.execute(
                "INSERT INTO jobs(execution_id,owner_id,device_id,tool,status,created_at) VALUES(?,?,?,?,?,?)",
                (execution_id, owner_id, device_id, tool, "running", time.time()),
            )
            self.conn.commit()

    def finish_job(
        self, execution_id: str, status: str, exit_code: int | None, error: str | None
    ) -> None:
        status = (
            status
            if status
            in {
                "ok",
                "completed",
                "started",
                "error",
                "timeout",
                "canceled",
                "agent_disconnected",
                "interrupted",
            }
            else "error"
        )
        error = "Remote error details omitted from persisted history" if error else None
        with self.lock:
            self.conn.execute(
                "UPDATE jobs SET status=?,completed_at=?,exit_code=?,error=? WHERE execution_id=?",
                (status, time.time(), exit_code, error, execution_id),
            )
            self.conn.commit()

    def add_audit(
        self,
        *,
        user_id: str,
        client_id: str,
        device_id: str | None,
        tool: str,
        args_summary: str,
        execution_id: str | None,
        status: str,
        duration_ms: int,
        exit_code: int | None,
        risk_class: str,
    ) -> int:
        with self.lock:
            cursor = self.conn.execute(
                """INSERT INTO audit_events(timestamp,user_id,client_id,device_id,tool,args_summary,
                execution_id,status,duration_ms,exit_code,risk_class) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    now_iso(),
                    user_id,
                    client_id,
                    device_id,
                    tool,
                    args_summary,
                    execution_id,
                    status,
                    duration_ms,
                    exit_code,
                    risk_class,
                ),
            )
            self.conn.commit()
            return int(cursor.lastrowid)

    def list_jobs(
        self,
        owner_id: str,
        *,
        limit: int = 100,
        active_only: bool = False,
        device_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["owner_id=?"]
        values: list[Any] = [owner_id]
        if active_only:
            clauses.append("status='running'")
        if device_id:
            clauses.append("device_id=?")
            values.append(device_id)
        values.append(limit)
        with self.lock:
            rows = self.conn.execute(
                f"SELECT * FROM jobs WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT ?",
                values,
            ).fetchall()
        return [dict(r) for r in rows]

    def overview(self, owner_id: str) -> dict[str, int]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT status,COUNT(*) AS n FROM devices WHERE owner_id=? GROUP BY status",
                (owner_id,),
            ).fetchall()
            active_jobs = self.conn.execute(
                "SELECT COUNT(*) AS n FROM jobs WHERE owner_id=? AND status='running'",
                (owner_id,),
            ).fetchone()["n"]
            active_enrollments = self.conn.execute(
                "SELECT COUNT(*) AS n FROM enrollment_tokens WHERE owner_id=? AND used_at IS NULL AND canceled_at IS NULL AND expires_at>=?",
                (owner_id, time.time()),
            ).fetchone()["n"]
            active_rollouts = self.conn.execute(
                "SELECT COUNT(*) AS n FROM fleet_rollouts WHERE owner_id=? AND status IN ('planned','running','paused')",
                (owner_id,),
            ).fetchone()["n"]
        counts = {str(r["status"]): int(r["n"]) for r in rows}
        total = sum(counts.values())
        return {
            "devices": total,
            "online": counts.get("online", 0),
            "offline": counts.get("offline", 0),
            "pending": counts.get("pending", 0),
            "revoked": counts.get("revoked", 0),
            "active_jobs": int(active_jobs),
            "active_enrollments": int(active_enrollments),
            "active_rollouts": int(active_rollouts),
        }

    def create_fleet_rollout(
        self,
        *,
        owner_id: str,
        created_by: str,
        target_version: str,
        manifest_url: str,
        device_ids: list[str],
        canary_count: int = 1,
        ring_size: int = 5,
        stop_on_failure: bool = True,
    ) -> dict[str, Any]:
        target_version = target_version.strip()
        manifest_url = manifest_url.strip()
        if not target_version:
            raise ValueError("target_version_required")
        if not manifest_url.startswith("https://"):
            raise ValueError("fleet_manifest_requires_https")
        ordered = list(dict.fromkeys(str(x) for x in device_ids if str(x)))
        if not ordered:
            raise ValueError("fleet_rollout_requires_devices")
        canary_count = max(1, min(int(canary_count), len(ordered)))
        ring_size = max(1, int(ring_size))
        with self.lock:
            rows = self.conn.execute(
                f"SELECT * FROM devices WHERE owner_id=? AND id IN ({','.join('?' for _ in ordered)})",
                [owner_id, *ordered],
            ).fetchall()
            found = {str(r["id"]): self._device(r) for r in rows}
            missing = [d for d in ordered if d not in found]
            if missing:
                raise KeyError(
                    f"fleet_devices_not_owned_or_missing:{','.join(missing)}"
                )
            for device_id in ordered:
                device = found[device_id]
                assert device is not None
                if device.get("revoked_at"):
                    raise ValueError(f"fleet_device_revoked:{device_id}")
                caps = device.get("capabilities") or {}
                if (
                    str(device.get("permission_profile")) != "FULL_CONTROL"
                    or local_max_profile(caps) != "FULL_CONTROL"
                ):
                    raise ValueError(f"fleet_device_requires_full_control:{device_id}")
                if not bool(caps.get("agent_update", False)):
                    raise ValueError(
                        f"fleet_device_update_capability_missing:{device_id}"
                    )
                if not bool(caps.get("agent_update_trust_configured", False)):
                    raise ValueError(
                        f"fleet_device_update_trust_not_configured:{device_id}"
                    )
            rollout_id = str(uuid.uuid4())
            now = time.time()
            self.conn.execute(
                """INSERT INTO fleet_rollouts(id,owner_id,target_version,manifest_url,status,current_ring,
                stop_on_failure,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    rollout_id,
                    owner_id,
                    target_version,
                    manifest_url,
                    "planned",
                    0,
                    1 if stop_on_failure else 0,
                    created_by,
                    now,
                    now,
                ),
            )
            for index, device_id in enumerate(ordered):
                if index < canary_count:
                    ring = 0
                else:
                    ring = 1 + ((index - canary_count) // ring_size)
                self.conn.execute(
                    """INSERT INTO fleet_rollout_devices(rollout_id,device_id,ring,state,updated_at)
                    VALUES(?,?,?,?,?)""",
                    (rollout_id, device_id, ring, "pending", now),
                )
            self.conn.execute(
                "INSERT INTO fleet_rollout_events(rollout_id,timestamp,event,detail_json) VALUES(?,?,?,?)",
                (
                    rollout_id,
                    now,
                    "created",
                    json.dumps(
                        {
                            "target_version": target_version,
                            "device_count": len(ordered),
                        },
                        separators=(",", ":"),
                    ),
                ),
            )
            self.conn.commit()
        result = self.get_fleet_rollout(owner_id, rollout_id)
        assert result is not None
        return result

    def list_fleet_rollouts(
        self, owner_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM fleet_rollouts WHERE owner_id=? ORDER BY created_at DESC LIMIT ?",
                (owner_id, max(1, min(int(limit), 200))),
            ).fetchall()
        return [self._fleet_rollout_summary(dict(row)) for row in rows]

    def _fleet_rollout_summary(self, rollout: dict[str, Any]) -> dict[str, Any]:
        rid = str(rollout["id"])
        with self.lock:
            rows = self.conn.execute(
                "SELECT state,COUNT(*) AS n FROM fleet_rollout_devices WHERE rollout_id=? GROUP BY state",
                (rid,),
            ).fetchall()
            total = self.conn.execute(
                "SELECT COUNT(*) AS n FROM fleet_rollout_devices WHERE rollout_id=?",
                (rid,),
            ).fetchone()["n"]
            max_ring = self.conn.execute(
                "SELECT COALESCE(MAX(ring),0) AS n FROM fleet_rollout_devices WHERE rollout_id=?",
                (rid,),
            ).fetchone()["n"]
        counts = {str(r["state"]): int(r["n"]) for r in rows}
        rollout = dict(rollout)
        rollout["stop_on_failure"] = bool(rollout.get("stop_on_failure"))
        rollout["device_count"] = int(total)
        rollout["max_ring"] = int(max_ring)
        rollout["state_counts"] = counts
        return rollout

    def get_fleet_rollout(
        self, owner_id: str, rollout_id: str
    ) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM fleet_rollouts WHERE id=? AND owner_id=?",
                (rollout_id, owner_id),
            ).fetchone()
            if not row:
                return None
            devices = self.conn.execute(
                """SELECT frd.*,d.display_name,d.hostname,d.agent_version,d.status AS device_status,
                d.capabilities_json,d.permission_profile,d.revoked_at
                FROM fleet_rollout_devices frd JOIN devices d ON d.id=frd.device_id
                WHERE frd.rollout_id=? ORDER BY frd.ring,d.display_name,d.id""",
                (rollout_id,),
            ).fetchall()
            events = self.conn.execute(
                "SELECT * FROM fleet_rollout_events WHERE rollout_id=? ORDER BY id DESC LIMIT 200",
                (rollout_id,),
            ).fetchall()
        result = self._fleet_rollout_summary(dict(row))
        result["devices"] = []
        for item in devices:
            d = dict(item)
            d["capabilities"] = json.loads(d.pop("capabilities_json") or "{}")
            result["devices"].append(d)
        result["events"] = []
        for event in events:
            e = dict(event)
            try:
                e["detail"] = json.loads(e.pop("detail_json") or "{}")
            except json.JSONDecodeError:
                e["detail"] = {}
            result["events"].append(e)
        return result

    def set_fleet_rollout_status(
        self,
        owner_id: str,
        rollout_id: str,
        status: str,
        *,
        last_error: str | None = None,
        current_ring: int | None = None,
    ) -> bool:
        allowed_status = {
            "planned",
            "running",
            "paused",
            "completed",
            "failed",
            "canceled",
        }
        if status not in allowed_status:
            raise ValueError("invalid_fleet_rollout_status")
        fields = ["status=?", "updated_at=?", "last_error=?"]
        values: list[Any] = [status, time.time(), last_error]
        if current_ring is not None:
            fields.append("current_ring=?")
            values.append(max(0, int(current_ring)))
        values.extend([rollout_id, owner_id])
        with self.lock:
            cur = self.conn.execute(
                f"UPDATE fleet_rollouts SET {','.join(fields)} WHERE id=? AND owner_id=?",
                values,
            )
            self.conn.commit()
            return cur.rowcount == 1

    def set_fleet_device_state(
        self,
        owner_id: str,
        rollout_id: str,
        device_id: str,
        state: str,
        *,
        stage_metadata_path: str | None = None,
        observed_version: str | None = None,
        last_error: str | None = None,
        event: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> bool:
        allowed_states = {
            "pending",
            "staging",
            "staged",
            "activating",
            "committed",
            "failed",
            "skipped",
            "rolled_back",
        }
        if state not in allowed_states:
            raise ValueError("invalid_fleet_device_state")
        now = time.time()
        with self.lock:
            owner = self.conn.execute(
                "SELECT 1 FROM fleet_rollouts WHERE id=? AND owner_id=?",
                (rollout_id, owner_id),
            ).fetchone()
            if not owner:
                return False
            cur = self.conn.execute(
                """UPDATE fleet_rollout_devices SET state=?,stage_metadata_path=COALESCE(?,stage_metadata_path),
                observed_version=COALESCE(?,observed_version),last_error=?,updated_at=?
                WHERE rollout_id=? AND device_id=?""",
                (
                    state,
                    stage_metadata_path,
                    observed_version,
                    last_error,
                    now,
                    rollout_id,
                    device_id,
                ),
            )
            if cur.rowcount and event:
                self.conn.execute(
                    "INSERT INTO fleet_rollout_events(rollout_id,device_id,timestamp,event,detail_json) VALUES(?,?,?,?,?)",
                    (
                        rollout_id,
                        device_id,
                        now,
                        event,
                        json.dumps(detail or {}, separators=(",", ":")),
                    ),
                )
            self.conn.commit()
            return cur.rowcount == 1

    def add_fleet_event(
        self,
        owner_id: str,
        rollout_id: str,
        event: str,
        *,
        device_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> bool:
        with self.lock:
            row = self.conn.execute(
                "SELECT 1 FROM fleet_rollouts WHERE id=? AND owner_id=?",
                (rollout_id, owner_id),
            ).fetchone()
            if not row:
                return False
            self.conn.execute(
                "INSERT INTO fleet_rollout_events(rollout_id,device_id,timestamp,event,detail_json) VALUES(?,?,?,?,?)",
                (
                    rollout_id,
                    device_id,
                    time.time(),
                    event,
                    json.dumps(detail or {}, separators=(",", ":")),
                ),
            )
            self.conn.commit()
            return True

    def cancel_fleet_rollout(self, owner_id: str, rollout_id: str) -> bool:
        now = time.time()
        with self.lock:
            row = self.conn.execute(
                "SELECT status FROM fleet_rollouts WHERE id=? AND owner_id=?",
                (rollout_id, owner_id),
            ).fetchone()
            if not row or row["status"] in {"completed", "canceled"}:
                return False
            self.conn.execute(
                "UPDATE fleet_rollouts SET status='canceled',updated_at=? WHERE id=? AND owner_id=?",
                (now, rollout_id, owner_id),
            )
            self.conn.execute(
                "UPDATE fleet_rollout_devices SET state='skipped',updated_at=? WHERE rollout_id=? AND state IN ('pending','staging','staged')",
                (now, rollout_id),
            )
            self.conn.execute(
                "INSERT INTO fleet_rollout_events(rollout_id,timestamp,event,detail_json) VALUES(?,?,?,?)",
                (rollout_id, now, "canceled", "{}"),
            )
            self.conn.commit()
            return True

    def recent_audit(
        self, owner_id: str, limit: int = 100, device_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self.lock:
            if device_id:
                rows = self.conn.execute(
                    "SELECT * FROM audit_events WHERE user_id=? AND device_id=? ORDER BY id DESC LIMIT ?",
                    (owner_id, device_id, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM audit_events WHERE user_id=? ORDER BY id DESC LIMIT ?",
                    (owner_id, limit),
                ).fetchall()
        return [dict(r) for r in rows]
