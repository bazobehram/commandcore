"""Bounded routing metadata for owner-signed jobs; NOT a trust verifier.

Only the independently configured device helper verifies the signature and
consumes the approval. Never sign on the controller or accept unsigned
alternate routing/argument fields.
"""

from __future__ import annotations

import base64
import json
import time
import uuid

# Initial narrowly scoped relay pilot; expand only with reviewed tool-specific
# acceptance, including transfer and updater semantics.
PILOT_TOOLS = {"fs.read", "fs.write", "shell.exec", "process.start"}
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


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _integer(value):
    n = int(value)
    if value == "-0" or not -(2**53 - 1) <= n <= 2**53 - 1:
        raise ValueError("unsupported integer")
    return n


def _number(value):
    raise ValueError("unsupported numeric representation")


def _decode(value, maximum):
    if not isinstance(value, str) or len(value) > ((maximum + 2) // 3) * 4:
        raise ValueError("invalid envelope")
    raw = base64.b64decode(value, validate=True)
    if len(raw) > maximum or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("invalid envelope")
    return raw


def _bounded(value, depth=0):
    if depth > 24:
        raise ValueError("nesting limit")
    if isinstance(value, dict):
        for k, v in value.items():
            _bounded(k, depth + 1)
            _bounded(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _bounded(v, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8", errors="strict")


def parse_routing(envelope, *, audience):
    """Return untrusted signed-byte metadata for routing only."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "payload_b64",
        "signature_b64",
    }:
        raise ValueError("invalid envelope")
    raw = _decode(envelope["payload_b64"], 65536)
    if len(_decode(envelope["signature_b64"], 64)) != 64:
        raise ValueError("invalid envelope")
    job = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_int=_integer,
        parse_float=_number,
        parse_constant=_number,
    )
    _bounded(job)
    if not isinstance(job, dict) or set(job) != FIELDS:
        raise ValueError("invalid job")
    if type(job["version"]) is not int or job["version"] != 1:
        raise ValueError("invalid version")
    if not audience or job["audience"] != audience or job["profile"] != "FULL_CONTROL":
        raise ValueError("invalid relay scope")
    for name in ("execution_id", "device_id"):
        value = job[name]
        if (
            not isinstance(value, str)
            or str(uuid.UUID(value)) != value
            or uuid.UUID(value).version != 4
        ):
            raise ValueError("invalid job identity")
    nonce = job["nonce"]
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(c not in "0123456789abcdef" for c in nonce)
    ):
        raise ValueError("invalid nonce")
    if not isinstance(job["tool"], str) or job["tool"] not in PILOT_TOOLS:
        raise ValueError("unsupported relay tool")
    args = job["arguments"]
    if not isinstance(args, dict) or set(args) & {
        "device_id",
        "selection_id",
        "owner_job",
    }:
        raise ValueError("invalid job arguments")
    start, end = job["issued_at"], job["expires_at"]
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 <= start <= int(time.time()) < end
        or not 0 < end - start <= 60
    ):
        raise ValueError("expired or future job")
    if job["tool"] == "shell.exec" and (
        type(args.get("timeout_ms")) is not int
        or not 100 <= args["timeout_ms"] <= 10000
    ):
        raise ValueError("signed shell timeout must be explicit and bounded")
    if "timeout_ms" in args and (
        type(args["timeout_ms"]) is not int or not 100 <= args["timeout_ms"] <= 3600000
    ):
        raise ValueError("invalid timeout")
    return job
