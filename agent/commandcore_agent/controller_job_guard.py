"""Protected-ledger preflight for delegated controller assertions.

Disposable opt-in helper admission pilot; no production provisioning. The root-owned local
policy must explicitly enable this separate trust domain. Never substitute a
controller signature for the independent owner-approval gate.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .controller_job import GRANT_ID, verify_controller_dispatch
from .owner_job_guard import _ledger


def _config(value, *, controller):
    fields = {"public_key_b64", "device_id", "audience", "ledger_path"}
    if controller:
        fields.add("grant_id")
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or any(not isinstance(v, str) or not v for v in value.values())
    ):
        raise ValueError("invalid local authorization policy")
    key = base64.b64decode(value["public_key_b64"], validate=True)
    if (
        len(key) != 32
        or base64.b64encode(key).decode("ascii") != value["public_key_b64"]
    ):
        raise ValueError("invalid public key")
    path = Path(value["ledger_path"])
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("invalid ledger identity")
    if controller and not GRANT_ID.fullmatch(value["grant_id"]):
        raise ValueError("invalid grant identity")
    return key, path


def controller_policy_mode(policy: dict) -> str:
    """Return legacy, delegated or explicitly combined; ambiguity fails closed."""
    fields = {
        "controller_job_authorization_required",
        "controller_job_authorization",
        "combined_owner_controller_authorization_enabled",
    }
    if not fields.intersection(policy):
        return "legacy"
    if policy.get("controller_job_authorization_required") is not True:
        raise ValueError("controller authorization not enabled")
    config = policy.get("controller_job_authorization")
    key, path = _config(config, controller=True)
    if "owner_job_authorization" not in policy:
        if "combined_owner_controller_authorization_enabled" in policy:
            raise ValueError("combined mode requires independent owner configuration")
        return "delegated"
    if policy.get("combined_owner_controller_authorization_enabled") is not True:
        raise ValueError("combined mode requires explicit independent local opt-in")
    owner = policy["owner_job_authorization"]
    owner_key, owner_path = _config(owner, controller=False)
    if (
        key == owner_key
        or path == owner_path
        or config["device_id"] != owner["device_id"]
        or config["audience"] != owner["audience"]
    ):
        raise ValueError(
            "authorities must have distinct keys and ledgers, same recipient"
        )
    return "combined"


def authorize_controller_dispatch(policy: dict, request: dict) -> dict:
    """Verify and consume one asserted ordinary job before any dispatch."""
    if (
        controller_policy_mode(policy) not in {"delegated", "combined"}
        or policy.get("configured_max_permission_profile") != "FULL_CONTROL"
        or policy.get("remote_jobs_enabled", True) is not True
        or "owner_job" in request
        or "temporary_owner_job" in request
        or request.get("permission_profile") != "FULL_CONTROL"
    ):
        raise ValueError("controller dispatch not permitted in this mode")
    config = policy["controller_job_authorization"]
    key, _ = _config(config, controller=True)
    job = verify_controller_dispatch(
        request.get("controller_job"),
        public_key=key,
        grant_id=config["grant_id"],
        device_id=config["device_id"],
        audience=config["audience"],
        now=int(time.time()),
        local_maximum=policy["configured_max_permission_profile"],
    )
    if job["tool"] != request.get("tool") or job["execution_id"] != request.get(
        "execution_id"
    ):
        raise ValueError("controller assertion does not match request")

    def exact(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    if exact(job["arguments"]) != exact(request.get("arguments")):
        raise ValueError("controller assertion arguments do not match")
    path = Path(config["ledger_path"])
    _ledger(path)
    # Dedicated protected ledger (never reuse the independent owner's ledger).
    # Signature scope includes grant rotation; old assertions cannot survive it.
    # No automatic creation or repair, and no dispatch on uncertain consumption.
    with (
        closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as db,
        db,
    ):
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if not job["issued_at"] <= int(time.time()) < job["expires_at"]:
            raise ValueError("assertion expired while waiting for ledger")
        db.execute(
            "INSERT INTO consumed VALUES (?, ?, ?, ?)",
            (job["device_id"], job["audience"], job["nonce"], job["execution_id"]),
        )
    return job
