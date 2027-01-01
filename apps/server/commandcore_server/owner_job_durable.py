"""Encrypted, bounded SQLite queue for the disabled-by-default owner-job pilot.

The queue stores never-executed proposals, not privileges or signing authority.
The enrolled local helper must independently verify and consume the signature.
A consumed proposal is never re-dispatched after a server crash.
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import json
import os
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .owner_job_proposals import (
    MAX_PENDING,
    MAX_TERMINAL,
    TERMINAL_TTL,
    Proposal,
    _arguments_json,
    matches_operation,
    new_proposal,
)

DOMAIN = b"CommandCore/durable-owner-proposals/v1"
SCHEMA = 1


class ProposalStoreUnavailable(RuntimeError):
    """Unavailable or invalid store; never include values or internal exceptions."""


def _private_path(path: Path, *, directory: bool = False):
    if not path.is_absolute() or path.resolve() != path:
        raise ProposalStoreUnavailable("invalid private proposal storage path")
    s = path.lstat()
    if (
        s.st_uid != os.geteuid()
        or stat.S_IMODE(s.st_mode) != (0o700 if directory else 0o600)
        or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
        or (not directory and s.st_nlink != 1)
    ):
        raise ProposalStoreUnavailable("invalid private proposal storage permissions")


def load_queue_key(path: str) -> bytes:
    """Read a dedicated random key from a service-account-only mounted file."""
    p = Path(path)
    try:
        _private_path(p.parent, directory=True)
        _private_path(p)
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            s = os.fstat(fd)
            if not (
                stat.S_ISREG(s.st_mode)
                and s.st_uid == os.geteuid()
                and stat.S_IMODE(s.st_mode) == 0o600
                and s.st_nlink == 1
                and 0 < s.st_size <= 128
            ):
                raise ValueError("bad key file")
            raw = os.read(fd, 129)
        finally:
            os.close(fd)
        if len(raw) != s.st_size:
            raise ValueError("bad key length")
        encoded = raw.removesuffix(b"\n")
        key = base64.b64decode(encoded, validate=True)
        if len(key) != 32 or base64.b64encode(key) != encoded:
            raise ValueError("wrong key encoding")
        return key
    except (ValueError, OSError, AttributeError) as exc:
        raise ProposalStoreUnavailable("invalid proposal queue key file") from exc


def _aad(p: Proposal, binding_hash: bytes) -> bytes:
    routing = {
        "execution_id": p.execution_id,
        "owner": p.owner,
        "requester_client": p.requester_client,
        "approver_client": p.approver_client,
        "device_id": p.device_id,
        "audience": p.audience,
        "expires_at": p.expires_at,
    }
    return (
        DOMAIN
        + b"\0"
        + binding_hash
        + b"\0"
        + json.dumps(
            routing, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    )


class SQLiteOwnerJobProposals:
    """Single-host SQLite store. Separate connections/transactions serialize claims.

    No in-memory fallback on permission, schema, key or I/O errors. The encrypted
    payload is removed on retirement; terminal records contain redacted routing
    metadata only. Earlier snapshots must not be restored with pending grants.
    """

    def __init__(
        self, path: str | Path, key: bytes, *, binding: bytes = b"isolated-fixture"
    ):
        self.path = Path(path)
        if (
            not isinstance(key, bytes)
            or len(key) != 32
            or not isinstance(binding, bytes)
            or not 0 < len(binding) <= 8192
        ):
            raise ProposalStoreUnavailable(
                "invalid proposal queue key or deployment binding"
            )
        self._cipher = AESGCM(key)
        self._binding_hash = hashlib.sha256(binding).digest()
        self._key_check = hmac.digest(
            key, DOMAIN + b"/key-check\0" + self._binding_hash, "sha256"
        )
        try:
            _private_path(self.path.parent, directory=True)
            created = False
            try:
                fd = os.open(
                    self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600
                )
            except FileExistsError:
                pass
            else:
                os.close(fd)
                created = True
            _private_path(self.path)
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if created:
                    conn.execute(
                        "CREATE TABLE queue_meta (id INTEGER PRIMARY KEY CHECK(id=1),"
                        " schema_version INTEGER NOT NULL, key_check BLOB NOT NULL,"
                        " last_seen INTEGER NOT NULL)"
                    )
                    conn.execute(
                        "CREATE TABLE proposals (execution_id TEXT PRIMARY KEY, owner TEXT NOT NULL,"
                        " requester_client TEXT NOT NULL, approver_client TEXT, device_id TEXT,"
                        " audience TEXT, expires_at INTEGER NOT NULL, nonce BLOB, ciphertext BLOB,"
                        " state TEXT NOT NULL CHECK(state IN ('pending','denied','expired','submitted','cancelled')),"
                        " terminal_expires INTEGER,"
                        " CHECK((state='pending' AND approver_client IS NOT NULL AND device_id IS NOT NULL"
                        " AND audience IS NOT NULL AND nonce IS NOT NULL AND ciphertext IS NOT NULL"
                        " AND terminal_expires IS NULL) OR (state!='pending' AND approver_client IS NULL"
                        " AND device_id IS NULL AND audience IS NULL AND nonce IS NULL AND ciphertext IS NULL"
                        " AND terminal_expires IS NOT NULL)))"
                    )
                    conn.execute(
                        "INSERT INTO queue_meta VALUES(1,?,?,0)",
                        (SCHEMA, self._key_check),
                    )
                self._check_meta(conn)
                conn.commit()
            finally:
                conn.close()
        except (OSError, sqlite3.Error, AttributeError) as exc:
            raise ProposalStoreUnavailable(
                "proposal store initialization failed"
            ) from exc

    def _connect(self):
        _private_path(self.path)
        conn = sqlite3.connect(
            self.path.as_uri() + "?mode=rw", uri=True, timeout=3, isolation_level=None
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("PRAGMA busy_timeout=3000")
            conn.execute("PRAGMA trusted_schema=OFF")
            if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                raise ProposalStoreUnavailable(
                    "unsupported proposal store journal mode"
                )
            return conn
        except BaseException:
            conn.close()
            raise

    def _check_meta(self, conn):
        rows = conn.execute(
            "SELECT schema_version,key_check,last_seen FROM queue_meta WHERE id=1"
        ).fetchall()
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if (
            tables != {"queue_meta", "proposals"}
            or len(rows) != 1
            or rows[0]["schema_version"] != SCHEMA
            or not isinstance(rows[0]["key_check"], bytes)
            or not hmac.compare_digest(rows[0]["key_check"], self._key_check)
            or type(rows[0]["last_seen"]) is not int
            or not 0 <= rows[0]["last_seen"] < 2**63 - 600
        ):
            raise ProposalStoreUnavailable("proposal store key or schema mismatch")
        return rows[0]["last_seen"]

    @contextmanager
    def _transaction(self, now):
        try:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = int(time.time()) if now is None else now
                if type(now) is not int or not 0 <= now < 2**63 - 600:
                    raise ValueError("invalid proposal time")
                # Never extend a proposal lifetime if wall clock moves backwards.
                now = max(now, self._check_meta(conn))
                conn.execute("UPDATE queue_meta SET last_seen=? WHERE id=1", (now,))
                self._expire(conn, now)
                # Keep observed time and expiry cleanup even when a caller
                # is denied; roll back any attempted operation under a savepoint.
                conn.execute("SAVEPOINT proposal_operation")
                try:
                    yield conn, now
                except ValueError:
                    conn.execute("ROLLBACK TO proposal_operation")
                    conn.execute("RELEASE proposal_operation")
                    conn.commit()
                    raise
                conn.execute("RELEASE proposal_operation")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()
        except (OSError, sqlite3.Error, InvalidTag) as exc:
            raise ProposalStoreUnavailable("proposal store unavailable") from exc

    @staticmethod
    def _trim_terminal(conn):
        conn.execute(
            "DELETE FROM proposals WHERE state!='pending' AND execution_id NOT IN "
            "(SELECT execution_id FROM proposals WHERE state!='pending' "
            "ORDER BY terminal_expires DESC, rowid DESC LIMIT ?)",
            (MAX_TERMINAL,),
        )

    @classmethod
    def _expire(cls, conn, now):
        conn.execute(
            "DELETE FROM proposals WHERE state!='pending' AND terminal_expires<=?",
            (now,),
        )
        conn.execute(
            "UPDATE proposals SET state='expired', terminal_expires=?, approver_client=NULL,"
            " device_id=NULL, audience=NULL, nonce=NULL, ciphertext=NULL "
            "WHERE state='pending' AND expires_at<=?",
            (now + TERMINAL_TTL, now),
        )
        cls._trim_terminal(conn)

    @classmethod
    def _retire(cls, conn, execution_id, state, now):
        n = conn.execute(
            "UPDATE proposals SET state=?, terminal_expires=?, approver_client=NULL,"
            "device_id=NULL, audience=NULL, nonce=NULL, ciphertext=NULL "
            "WHERE execution_id=? AND state='pending'",
            (state, now + TERMINAL_TTL, execution_id),
        ).rowcount
        if n != 1:
            raise ValueError("proposal unavailable")
        cls._trim_terminal(conn)

    def _decode(self, row):
        p = Proposal(
            row["execution_id"],
            row["owner"],
            row["requester_client"],
            row["approver_client"],
            row["device_id"],
            row["audience"],
            row["expires_at"],
            "",
        )
        try:
            plaintext = self._cipher.decrypt(
                row["nonce"], row["ciphertext"], _aad(p, self._binding_hash)
            )
            canonical = _arguments_json(json.loads(plaintext.decode("ascii")))
            if canonical.encode("ascii") != plaintext:
                raise ValueError("noncanonical stored arguments")
        except (ValueError, TypeError, UnicodeError, InvalidTag) as exc:
            raise ProposalStoreUnavailable(
                "stored proposal authentication failed"
            ) from exc
        return Proposal(
            p.execution_id,
            p.owner,
            p.requester_client,
            p.approver_client,
            p.device_id,
            p.audience,
            p.expires_at,
            canonical,
        )

    def create(
        self,
        *,
        owner,
        requester_client,
        approver_client,
        device_id,
        audience,
        arguments,
        now=None,
    ):
        with self._transaction(now) as (conn, current):
            if (
                conn.execute(
                    "SELECT COUNT(*) FROM proposals WHERE state='pending'"
                ).fetchone()[0]
                >= MAX_PENDING
            ):
                raise ValueError("proposal queue full")
            p = new_proposal(
                owner=owner,
                requester_client=requester_client,
                approver_client=approver_client,
                device_id=device_id,
                audience=audience,
                arguments=arguments,
                now=current,
            )
            nonce = os.urandom(12)
            encrypted = self._cipher.encrypt(
                nonce, p.arguments_json.encode("ascii"), _aad(p, self._binding_hash)
            )
            conn.execute(
                "INSERT INTO proposals(execution_id,owner,requester_client,approver_client,device_id,audience,"
                "expires_at,nonce,ciphertext,state) VALUES(?,?,?,?,?,?,?,?,?,'pending')",
                (
                    p.execution_id,
                    p.owner,
                    p.requester_client,
                    p.approver_client,
                    p.device_id,
                    p.audience,
                    p.expires_at,
                    nonce,
                    encrypted,
                ),
            )
            return p.preview()

    def requester_status(self, *, owner, requester_client, execution_id, now=None):
        with self._transaction(now) as (conn, _):
            row = conn.execute(
                "SELECT * FROM proposals WHERE execution_id=? AND owner=? AND requester_client=?",
                (execution_id, owner, requester_client),
            ).fetchone()
            if row is None:
                raise ValueError("proposal unavailable")
            result = {"execution_id": execution_id, "status": row["state"]}
            if row["state"] == "pending":
                self._decode(
                    row
                )  # authenticate routing metadata without exposing arguments
                result["proposal_expires_at"] = row["expires_at"]
            return result

    def _get(self, conn, execution_id, owner, approver_client):
        row = conn.execute(
            "SELECT * FROM proposals WHERE execution_id=? AND owner=? AND approver_client=? AND state='pending'",
            (execution_id, owner, approver_client),
        ).fetchone()
        if row is None:
            raise ValueError("proposal unavailable")
        return self._decode(row)

    def approver_pending(self, *, owner, approver_client, now=None):
        with self._transaction(now) as (conn, _):
            entries = []
            rows = conn.execute(
                "SELECT * FROM proposals WHERE state='pending' AND owner=? AND approver_client=? "
                "ORDER BY expires_at ASC, rowid ASC LIMIT ?",
                (owner, approver_client, MAX_PENDING),
            ).fetchall()
            for row in rows:
                p = self._decode(row)
                entries.append(
                    {
                        "execution_id": p.execution_id,
                        "device_id": p.device_id,
                        "tool": "shell.exec",
                        "proposal_expires_at": p.expires_at,
                        "status": "pending",
                    }
                )
            return entries

    def preview(self, *, owner, approver_client, execution_id, now=None):
        with self._transaction(now) as (conn, _):
            return self._get(conn, execution_id, owner, approver_client).preview()

    def deny(self, *, owner, approver_client, execution_id, now=None):
        with self._transaction(now) as (conn, current):
            p = self._get(conn, execution_id, owner, approver_client)
            self._retire(conn, p.execution_id, "denied", current)

    def cancel(self, *, owner, requester_client, execution_id, now=None):
        with self._transaction(now) as (conn, current):
            row = conn.execute(
                "SELECT execution_id FROM proposals WHERE execution_id=? AND owner=? AND requester_client=? AND state='pending'",
                (execution_id, owner, requester_client),
            ).fetchone()
            if row is None:
                raise ValueError("proposal unavailable")
            self._retire(conn, execution_id, "cancelled", current)

    def consume(self, *, owner, approver_client, job, now=None):
        with self._transaction(now) as (conn, current):
            p = self._get(conn, job.get("execution_id"), owner, approver_client)
            if not matches_operation(p, owner, approver_client, job, current):
                raise ValueError("proposal unavailable or operation mismatch")
            # Commit before returning to HTTP adapter/dispatch. Crash or dispatch
            # failure is never an implicit authorization to retry this proposal.
            self._retire(conn, p.execution_id, "submitted", current)

    def sweep(self, *, now=None):
        with self._transaction(now):
            pass


def build_owner_job_proposals(settings):
    if not settings.owner_job_temporary_pilot_enabled:
        return None
    if not settings.owner_job_queue_db_path or not settings.owner_job_queue_key_file:
        raise ProposalStoreUnavailable(
            "temporary pilot requires separate durable proposal storage and key"
        )
    path = Path(settings.owner_job_queue_db_path)
    if path.resolve() == Path(settings.db_path).resolve():
        raise ProposalStoreUnavailable(
            "proposal store must not use the controller database"
        )
    binding = json.dumps(
        {
            "issuer": settings.oauth_issuer,
            "audience": settings.public_base_url,
            "owner": settings.owner_job_pilot_subject,
            "requester": settings.owner_job_temporary_requester_client_id,
            "approver": settings.owner_job_pilot_client_id,
            "recipient": settings.owner_job_pilot_device_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return SQLiteOwnerJobProposals(
        path, load_queue_key(settings.owner_job_queue_key_file), binding=binding
    )
