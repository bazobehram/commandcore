"""Reference verifier for locally delegated controller dispatch, isolated pilot.

This is deliberately a separate trust domain from human owner approval. It
does not mint a grant, accept a temporary elevation or enable live dispatch.
A local administrator must independently provision a controller public key
and a random grant identity. Rotating that identity invalidates old grants.
The server may issue assertions only for a currently authorized ordinary
FULL_CONTROL operation, never to satisfy a human approval.
"""

from __future__ import annotations

import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .owner_job import MAX_PAYLOAD, _decode, validate_job_payload

DOMAIN = b"commandcore-controller-dispatch-v1\x00"
GRANT_ID = re.compile(r"[0-9a-f]{64}")


def signing_message(grant_id: str, payload: bytes) -> bytes:
    """Domain-separated assertion bytes, pinned to one local grant."""
    if not isinstance(grant_id, str) or not GRANT_ID.fullmatch(grant_id):
        raise ValueError("invalid controller grant identity")
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise ValueError("invalid assertion size")
    return DOMAIN + grant_id.encode("ascii") + b"\x00" + payload


def verify_controller_dispatch(
    envelope: dict,
    *,
    public_key: bytes,
    grant_id: str,
    device_id: str,
    audience: str,
    now: int,
    local_maximum: str,
) -> dict:
    """Verify one exact ordinary full-control assertion; no execution."""
    if local_maximum != "FULL_CONTROL":
        raise ValueError("local controller grant unavailable")
    if not isinstance(envelope, dict) or set(envelope) != {
        "payload_b64",
        "signature_b64",
    }:
        raise ValueError("invalid controller assertion")
    payload = _decode(envelope["payload_b64"], MAX_PAYLOAD)
    signature = _decode(envelope["signature_b64"], 64)
    message = signing_message(grant_id, payload)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("invalid controller signature") from exc
    job = validate_job_payload(
        payload,
        device_id=device_id,
        audience=audience,
        now=now,
        maximum_profile=local_maximum,
    )
    if job["profile"] != "FULL_CONTROL":
        raise ValueError("ordinary full control required")
    return job
