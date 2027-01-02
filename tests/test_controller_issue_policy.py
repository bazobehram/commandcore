"""Disabled issuer admission: fresh database and verified token claims."""

from dataclasses import replace

import pytest
from commandcore_server.auth import FULL_SCOPE, OWNER_APPROVAL_SCOPE, STANDARD_SCOPE
from commandcore_server.controller_issue_policy import (
    ControllerRecipient,
    require_current_controller_grant,
)
from commandcore_server.db import Database
from commandcore_server.models import Principal


def test_current_grant_rechecked_after_downgrade_revocation_and_expiry(tmp_path):
    db = Database(str(tmp_path / "fixture.sqlite3"))
    caps = {
        "local_max_permission_profile": "FULL_CONTROL",
        "privileged_helper": True,
        "controller_job_authorization_required": True,
        "remote_jobs_enabled": True,
    }
    d = db.register_device(
        owner_id="owner",
        display_name="fixture",
        hostname="fixture",
        platform="Linux",
        architecture="x86_64",
        agent_version="0.9.6",
        agent_protocol_version="1",
        public_key_b64="AA==",
        capabilities=caps,
        auto_approve=True,
    )
    did = d["device_id"]
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="0.9.6",
        agent_protocol_version="1",
        capabilities=caps,
    )
    assert db.set_permission("owner", did, "FULL_CONTROL")
    assert db.upsert_device_grant("owner", did, "delegate", "FULL_CONTROL", "owner")
    recipient = ControllerRecipient(did, "owner", 1, "https://issuer.example/")
    principal = Principal(
        "delegate",
        "client-1",
        "oauth2",
        (FULL_SCOPE,),
        recipient.oauth_issuer,
        2000,
    )

    def authorize(p=principal, r=recipient, now=1000):
        return require_current_controller_grant(db, p, r, now=now)

    authorize()
    for invalid in (
        replace(principal, expires_at=None),
        replace(principal, expires_at=1000),
        replace(principal, scopes=(STANDARD_SCOPE,)),
        replace(principal, scopes=(FULL_SCOPE, OWNER_APPROVAL_SCOPE)),
        replace(principal, auth_kind="bootstrap-bearer"),
        replace(principal, issuer="https://other.example/"),
        replace(principal, subject="other"),
        replace(principal, client_id="oauth-client"),
    ):
        with pytest.raises(ValueError):
            authorize(invalid)
    with pytest.raises(ValueError):
        authorize(r=replace(recipient, device_key_generation=2))
    with pytest.raises(ValueError):
        authorize(r=replace(recipient, owner_id="other"))
    db.mark_offline(did)
    with pytest.raises(ValueError):
        authorize()
    for capability, value in (
        ("controller_job_authorization_required", False),
        ("privileged_helper", False),
        ("local_max_permission_profile", "STANDARD"),
        ("remote_jobs_enabled", False),
    ):
        db.mark_online(
            did,
            ip="127.0.0.1",
            agent_version="0.9.6",
            agent_protocol_version="1",
            capabilities={**caps, capability: value},
        )
        with pytest.raises(ValueError):
            authorize()
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="0.9.6",
        agent_protocol_version="1",
        capabilities=caps,
    )
    authorize()
    assert db.set_permission("owner", did, "STANDARD")
    with pytest.raises(ValueError):
        authorize()
    assert db.set_permission("owner", did, "FULL_CONTROL")
    authorize()
    assert db.upsert_device_grant("owner", did, "delegate", "STANDARD", "owner")
    with pytest.raises(ValueError):
        authorize()
    assert db.upsert_device_grant("owner", did, "delegate", "FULL_CONTROL", "owner")
    authorize()
    assert db.revoke_device_grant("owner", did, "delegate")
    with pytest.raises(ValueError):
        authorize()
    owner = replace(principal, subject="owner")
    authorize(owner)
    assert db.revoke_device("owner", did)
    with pytest.raises(ValueError):
        authorize(owner)
