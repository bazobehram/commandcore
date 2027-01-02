"""Temporary administrator operation adapter eligibility.

The shared approval flow is independent of the operating system. A platform is
admitted only after its local independently opted-in helper can verify and
consume the exact owner signature. A capability claim is not attestation.
No adapter is advertised as production-ready by this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ApprovalAdapter:
    name: str
    stage: str

    @property
    def pilot_dispatch(self) -> bool:
        return self.stage == "disposable_pilot"


_ADAPTERS = {
    "linux": ApprovalAdapter("linux-root-helper-v1", "disposable_pilot"),
    "windows": ApprovalAdapter(
        "windows-elevated-service", "awaiting_native_acceptance"
    ),
    "macos": ApprovalAdapter("macos-privileged-daemon", "awaiting_native_adapter"),
    "android": ApprovalAdapter(
        "android-platform-permissions", "platform_permissions_only"
    ),
    "ios": ApprovalAdapter("ios-platform-permissions", "platform_permissions_only"),
    "ipados": ApprovalAdapter(
        "ipados-platform-permissions", "platform_permissions_only"
    ),
}
_UNKNOWN = ApprovalAdapter("unsupported", "unsupported")


def approval_adapter(platform: Any) -> ApprovalAdapter:
    if not isinstance(platform, str):
        return _UNKNOWN
    return _ADAPTERS.get(platform.casefold(), _UNKNOWN)


def temporary_pilot_device_eligible(device: dict[str, Any]) -> bool:
    """Evaluate the existing local-helper prerequisites, without elevating grants."""
    if not approval_adapter(device.get("platform")).pilot_dispatch:
        return False
    caps = device.get("capabilities")
    if not isinstance(caps, dict):
        return False
    return (
        caps.get("local_max_permission_profile") == "FULL_CONTROL"
        and caps.get("privileged_helper") is True
        and caps.get("owner_job_authorization_required") is True
        and caps.get("temporary_owner_job_authorization_enabled") is True
    )
