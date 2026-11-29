"""Reference verifier for independent owner-signed job envelopes.

Not connected to live dispatch. Only an independently provisioned public key
and protected replay ledger are valid trust inputs. Never execute unsigned
controller-provided arguments in place of the verified payload.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .permissions import is_allowed

DOMAIN = b"commandcore-owner-job-v1\x00"
MAX_PAYLOAD = 64 * 1024
MAX_LIFETIME = 60
FIELDS = {
    "version",
    "device_id",
    "audience",
    "execution_id",
    "nonce",
    "issued_at",
    "expires_at",
    "profile",
    "tool",
    "arguments",
}
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
NONCE = re.compile(r"[0-9a-f]{64}")
TOOL = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
PROFILES = {"READ_ONLY", "STANDARD", "FULL_CONTROL"}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate job field")
        result[key] = value
    return result


def _reject_number(value):
    raise ValueError("unsupported numeric representation")


def _parse_integer(value: str) -> int:
    if value == "-0":
        raise ValueError("unsupported numeric representation")
    return int(value)


def _decode(value: str, maximum: int) -> bytes:
    if not isinstance(value, str) or len(value) > ((maximum + 2) // 3) * 4:
        raise ValueError("invalid job envelope")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid job envelope") from exc
    if len(data) > maximum or base64.b64encode(data).decode("ascii") != value:
        raise ValueError("invalid job envelope")
    return data


def _validate_json(value: Any, depth: int = 0) -> None:
    if depth > 24:
        raise ValueError("job nesting limit")
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
    elif type(value) is int:
        if not -(2**53 - 1) <= value <= 2**53 - 1:
            raise ValueError("integer outside interoperable range")
    elif isinstance(value, list):
        for item in value:
            _validate_json(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_json(key, depth + 1)
            _validate_json(item, depth + 1)
    elif value is not None and type(value) is not bool:
        raise ValueError("unsupported JSON value")


def verify_job(
    envelope: dict,
    *,
    public_key: bytes,
    device_id: str,
    audience: str,
    now: int,
    maximum_profile: str,
) -> dict:
    """Verify signature and exact signed payload; does not consume or dispatch."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "payload_b64",
        "signature_b64",
    }:
        raise ValueError("invalid job envelope")
    payload = _decode(envelope["payload_b64"], MAX_PAYLOAD)
    signature = _decode(envelope["signature_b64"], 64)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, DOMAIN + payload
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("invalid owner signature") from exc
    return validate_job_payload(
        payload,
        device_id=device_id,
        audience=audience,
        now=now,
        maximum_profile=maximum_profile,
    )


def validate_job_payload(
    payload: bytes,
    *,
    device_id: str,
    audience: str,
    now: int,
    maximum_profile: str,
) -> dict:
    """Validate exact unsigned bytes; this does NOT authorize execution."""
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise ValueError("invalid signed job size")
    try:
        job = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique,
            parse_int=_parse_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
        _validate_json(job)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid signed job") from exc
    if (
        not isinstance(job, dict)
        or set(job) != FIELDS
        or type(job["version"]) is not int
        or job["version"] != 1
    ):
        raise ValueError("invalid signed job")
    if any(
        not isinstance(job[k], str) or not ID.fullmatch(job[k])
        for k in ("device_id", "execution_id")
    ):
        raise ValueError("invalid job identity")
    if (
        not isinstance(job["audience"], str)
        or not job["audience"]
        or len(job["audience"]) > 256
    ):
        raise ValueError("invalid job audience")
    if job["device_id"] != device_id or job["audience"] != audience:
        raise ValueError("wrong job recipient")
    if not isinstance(job["nonce"], str) or not NONCE.fullmatch(job["nonce"]):
        raise ValueError("invalid job nonce")
    if (
        not isinstance(job["tool"], str)
        or len(job["tool"]) > 128
        or not TOOL.fullmatch(job["tool"])
    ):
        raise ValueError("invalid tool")
    if not isinstance(job["arguments"], dict):
        raise ValueError("invalid arguments")
    rank = {"READ_ONLY": 0, "STANDARD": 1, "FULL_CONTROL": 2}
    if (
        not isinstance(job["profile"], str)
        or job["profile"] not in PROFILES
        or maximum_profile not in PROFILES
    ):
        raise ValueError("invalid permission profile")
    if rank[job["profile"]] > rank[maximum_profile]:
        raise ValueError("local ceiling exceeded")
    if not is_allowed(job["profile"], job["tool"]):
        raise ValueError("tool denied by local profile")
    start, end = job["issued_at"], job["expires_at"]
    if type(now) is not int or type(start) is not int or type(end) is not int:
        raise ValueError("invalid job time")
    if not 0 <= start <= now < end or not 0 < end - start <= MAX_LIFETIME:
        raise ValueError("expired or future job")
    return job


def verify_and_consume(
    envelope: dict,
    *,
    ledger: Path,
    public_key: bytes,
    device_id: str,
    audience: str,
    now: int,
    maximum_profile: str,
) -> dict:
    """Reference ledger: consume once before dispatch, across process restarts.

    Caller MUST provision and protect ledger, its directory and database
    sidecars independently of the remote execution identity. The ledger is
    deliberately not pruned: clock rollback cannot make a spent nonce fresh.
    A crash after commit consumes the approval, even if no job runs.
    """
    job = verify_job(
        envelope,
        public_key=public_key,
        device_id=device_id,
        audience=audience,
        now=now,
        maximum_profile=maximum_profile,
    )
    with closing(sqlite3.connect(ledger, timeout=5)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute(
            "CREATE TABLE IF NOT EXISTS consumed ("
            "device_id TEXT NOT NULL, audience TEXT NOT NULL, nonce TEXT NOT NULL,"
            "execution_id TEXT NOT NULL, PRIMARY KEY(device_id, audience, nonce),"
            "UNIQUE(device_id, audience, execution_id))"
        )
        try:
            db.execute(
                "INSERT INTO consumed VALUES (?, ?, ?, ?)",
                (job["device_id"], job["audience"], job["nonce"], job["execution_id"]),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("owner approval already consumed") from exc
    return job
