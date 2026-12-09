"""Tests for Phase 6 CI device matrix and temporary test device workflows."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.device_matrix_runner import (
    MAX_DURATION_MINUTES,
    validate_duration_minutes,
)

ROOT = Path(__file__).resolve().parents[1]
MATRIX_WF = ROOT / ".github" / "workflows" / "ci-device-matrix.yml"
LAUNCH_WF = ROOT / ".github" / "workflows" / "launch-test-device.yml"


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_ci_device_matrix_covers_linux_arm64_and_windows() -> None:
    wf = _load_yaml(MATRIX_WF)
    assert wf["permissions"] == {"contents": "read"}
    job = wf["jobs"]["device-matrix"]
    assert job["timeout-minutes"] <= 40
    # Job-level `if:` must never reference `matrix.` (invalid in GitHub Actions)
    for job_def in wf["jobs"].values():
        assert "matrix." not in str(job_def.get("if", ""))
    raw = MATRIX_WF.read_text(encoding="utf-8")
    for expected in (
        "linux-x86_64",
        "ubuntu-24.04",
        "linux-arm64",
        "ubuntu-22.04-arm",
        "windows-x64",
        "windows-latest",
        "tests/device_matrix_runner.py",
        "if: always()",
    ):
        assert expected in raw


def test_launch_test_device_enforces_guardrails_and_always_cleanup() -> None:
    wf = _load_yaml(LAUNCH_WF)
    on_block = wf.get("on", wf.get(True))
    assert set(on_block.keys()) == {"workflow_dispatch"}
    inputs = on_block["workflow_dispatch"]["inputs"]
    assert set(inputs["os"]["options"]) == {
        "linux-x86_64",
        "linux-arm64",
        "windows-x64",
    }
    assert set(inputs["permission_profile"]["options"]) == {"STANDARD", "READ_ONLY"}
    assert wf["permissions"] == {"contents": "read"}
    for job_name in ("ephemeral-test-device", "isolated-sandbox-device"):
        assert wf["jobs"][job_name]["timeout-minutes"] <= 30
    sandbox_job = wf["jobs"]["isolated-sandbox-device"]
    assert sandbox_job["environment"] == "test-device-sandbox"
    raw = LAUNCH_WF.read_text(encoding="utf-8")
    assert "commandcore.app" in raw
    assert "BLOCKED:" in raw
    assert "if: always()" in raw
    assert "/api/devices/" in raw and "/revoke" in raw


def test_workflow_action_pin_script_passes_for_phase6_workflows() -> None:
    res = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_workflow_action_pins.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_validate_duration_minutes_bounds() -> None:
    assert validate_duration_minutes(1) == 1
    assert validate_duration_minutes(MAX_DURATION_MINUTES) == MAX_DURATION_MINUTES
    with pytest.raises(ValueError):
        validate_duration_minutes(0)
    with pytest.raises(ValueError):
        validate_duration_minutes(MAX_DURATION_MINUTES + 1)
