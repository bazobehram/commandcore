"""Optional root-helper owner authorization, with a protected spent ledger.

This guard is not a sandbox. Its trust depends on local root and isolation of
the ordinary remote execution identity from root and the helper service.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

from .owner_job import verify_job
from .root_trust import check_root_directory

SCHEMA = (
    "CREATE TABLE consumed ("
    "device_id TEXT NOT NULL, audience TEXT NOT NULL, nonce TEXT NOT NULL,"
    "execution_id TEXT NOT NULL, PRIMARY KEY(device_id, audience, nonce),"
    "UNIQUE(device_id, audience, execution_id))"
)


def _directory(path: Path) -> None:
    if os.geteuid() != 0 or not path.is_absolute() or path.resolve() != path:
        raise ValueError("independent root-owned ledger path required")
    check_root_directory(path.parent)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("ledger directory must be root-only")


def _ledger(path: Path) -> None:
    _directory(path)
    for suffix in ("", "-journal", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        try:
            info = p.lstat()
        except FileNotFoundError:
            if not suffix:
                raise
            continue
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError("untrusted ledger or sidecar")


def initialize_ledger(path: Path) -> None:
    """Local administrator only, provision once; never reset a spent ledger."""
    _directory(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    os.close(fd)
    # On failure retain the file and require independent operator review.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute(SCHEMA)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    _ledger(path)


def authorize(policy: dict, request: dict) -> dict:
    """Verify, consume and return only signed FULL_CONTROL operation bytes."""
    config = policy["owner_job_authorization"]
    if (
        not isinstance(config, dict)
        or set(config) != {"public_key_b64", "device_id", "audience", "ledger_path"}
        or any(not isinstance(v, str) or not v for v in config.values())
    ):
        raise ValueError("invalid owner authorization configuration")
    key = base64.b64decode(config["public_key_b64"], validate=True)
    if (
        len(key) != 32
        or base64.b64encode(key).decode("ascii") != config["public_key_b64"]
    ):
        raise ValueError("invalid owner key")
    job = verify_job(
        request.get("owner_job"),
        public_key=key,
        device_id=config["device_id"],
        audience=config["audience"],
        now=int(time.time()),
        maximum_profile="FULL_CONTROL",
    )
    if (
        job["profile"] != "FULL_CONTROL"
        or job["tool"] != request.get("tool")
        or job["execution_id"] != request.get("execution_id")
    ):
        raise ValueError("signed job does not match helper request")

    def exact_args(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    if exact_args(job["arguments"]) != exact_args(request.get("arguments")):
        raise ValueError("signed arguments do not match helper request")
    path = Path(config["ledger_path"])
    _ledger(path)
    # Never create or silently repair a missing ledger/table at execution.
    # Use verified signed arguments, not alternate transport arguments.
    with (
        closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as db,
        db,
    ):
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if not job["issued_at"] <= int(time.time()) < job["expires_at"]:
            raise ValueError("job expired while waiting for ledger")
        db.execute(
            "INSERT INTO consumed VALUES (?, ?, ?, ?)",
            (job["device_id"], job["audience"], job["nonce"], job["execution_id"]),
        )
    return job
