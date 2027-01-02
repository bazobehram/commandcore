"""Admission preflight for the disabled delegated-controller pilot.

Not an issuer or signing endpoint. Call with a freshly authenticated principal
and independently configured recipient immediately before signing under the
future dispatch serialization boundary. This check alone does not establish
local trust, serialize revocation, or authorize any operation.
"""

from __future__ import annotations

from dataclasses import dataclass

from .auth import FULL_SCOPE, OWNER_APPROVAL_SCOPE, scope_allows
from .db import Database
from .models import Principal


@dataclass(frozen=True)
class ControllerRecipient:
    """Future protected configuration, never populated from an Agent message."""

    device_id: str
    owner_id: str
    device_key_generation: int
    oauth_issuer: str


def require_current_controller_grant(
    db: Database, principal: Principal, recipient: ControllerRecipient, *, now: int
) -> None:
    """Deny stale, unknown or insufficient current authority without signing."""
    if (
        principal.auth_kind != "oauth2"
        or not recipient.oauth_issuer
        or principal.issuer != recipient.oauth_issuer
        or not principal.subject
        or principal.client_id in {"", "unknown", "oauth-client"}
        or not scope_allows(principal.scopes, FULL_SCOPE)
        or OWNER_APPROVAL_SCOPE in principal.scopes
        or type(now) is not int
        or type(principal.expires_at) is not int
        or principal.expires_at <= now
        or type(recipient.device_key_generation) is not int
        or recipient.device_key_generation < 1
    ):
        raise ValueError("controller_grant_not_authorized")
    device = db.get_accessible_device(principal.subject, recipient.device_id)
    if (
        not device
        or device.get("id") != recipient.device_id
        or device.get("owner_id") != recipient.owner_id
        or device.get("key_generation") != recipient.device_key_generation
        or not device.get("approved_at")
        or device.get("revoked_at") is not None
        or device.get("status") != "online"
        or device.get("permission_profile") != "FULL_CONTROL"
        or device.get("access_max_permission_profile") != "FULL_CONTROL"
    ):
        raise ValueError("controller_grant_not_authorized")
    caps = device.get("capabilities")
    if (
        not isinstance(caps, dict)
        or caps.get("local_max_permission_profile") != "FULL_CONTROL"
        or caps.get("privileged_helper") is not True
        or caps.get("controller_job_authorization_required") is not True
        or caps.get("remote_jobs_enabled") is not True
    ):
        raise ValueError("controller_grant_not_authorized")
