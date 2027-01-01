import pytest

from commandcore_server.owner_job_capabilities import (
    approval_adapter,
    temporary_pilot_device_eligible,
)


CAPS = {
    "local_max_permission_profile": "FULL_CONTROL",
    "privileged_helper": True,
    "owner_job_authorization_required": True,
    "temporary_owner_job_authorization_enabled": True,
}


@pytest.mark.parametrize("platform", ["Linux", "linux", "LINUX"])
def test_linux_pilot_adapter_requires_all_local_controls(platform):
    device = {"platform": platform, "capabilities": CAPS.copy()}
    assert approval_adapter(platform).name == "linux-root-helper-v1"
    assert temporary_pilot_device_eligible(device)
    for cap in CAPS:
        altered = dict(CAPS)
        altered.pop(cap)
        assert not temporary_pilot_device_eligible(
            {"platform": platform, "capabilities": altered}
        )
    assert not temporary_pilot_device_eligible(
        {"platform": platform, "capabilities": dict(CAPS, privileged_helper=1)}
    )


@pytest.mark.parametrize(
    ("platform", "stage"),
    [
        ("Windows", "awaiting_native_acceptance"),
        ("macOS", "awaiting_native_adapter"),
        ("Android", "platform_permissions_only"),
        ("iOS", "platform_permissions_only"),
        ("iPadOS", "platform_permissions_only"),
        ("FreeBSD", "unsupported"),
        ("", "unsupported"),
        (None, "unsupported"),
    ],
)
def test_other_platforms_cannot_enable_linux_pilot_by_claiming_caps(platform, stage):
    assert approval_adapter(platform).stage == stage
    assert not temporary_pilot_device_eligible(
        {"platform": platform, "capabilities": CAPS.copy()}
    )


@pytest.mark.parametrize("caps", [None, [], "FULL_CONTROL", {}])
def test_missing_or_invalid_capability_shape_fails_closed(caps):
    assert not temporary_pilot_device_eligible(
        {"platform": "Linux", "capabilities": caps}
    )
