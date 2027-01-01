"""Tests for Phase 6 CI device matrix and temporary test device workflows."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MATRIX_WF = ROOT / ".github" / "workflows" / "ci-device-matrix.yml"
LAUNCH_WF = ROOT / ".github" / "workflows" / "launch-test-device.yml"
RUNNER_PATH = ROOT / "tests" / "device_matrix_runner.py"


def _load_runner_module():
    spec = importlib.util.spec_from_file_location("device_matrix_runner", RUNNER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ci_device_matrix_covers_linux_arm64_and_windows() -> None:
    raw = MATRIX_WF.read_text(encoding="utf-8")
    assert re.search(r"(?m)^permissions:\n\s+contents:\s+read\b", raw)
    # Job-level `if:` must never reference `matrix.` (invalid in GitHub Actions)
    for match in re.finditer(r"(?m)^    if:\s*(.+)$", raw):
        assert not re.search(r"(?<![\w-])matrix\.", match.group(1))
    for expected in (
        "linux-x86_64",
        "ubuntu-24.04-x64",
        "linux-arm64",
        "ubuntu-22.04-arm64",
        "windows-x64",
        "windows-server-2025-x64",
        "tests/device_matrix_runner.py",
        "if: always()",
        "timeout-minutes: 35",
    ):
        assert expected in raw


def test_launch_test_device_enforces_guardrails_and_always_cleanup() -> None:
    raw = LAUNCH_WF.read_text(encoding="utf-8")
    assert re.search(r"(?m)^on:\n  workflow_dispatch:\n", raw)
    assert "\n  push:" not in raw and "\n  pull_request:" not in raw
    assert re.search(r"(?m)^permissions:\n\s+contents:\s+read\b", raw)
    timeouts = [int(m.group(1)) for m in re.finditer(r"timeout-minutes:\s*(\d+)", raw)]
    assert timeouts and all(t <= 30 for t in timeouts)
    for expected in (
        "linux-x86_64",
        "linux-arm64",
        "windows-x64",
        "STANDARD",
        "READ_ONLY",
        "environment: test-device-sandbox",
        "commandcore.app",
        "BLOCKED:",
        "if: always()",
        "/api/devices/",
        "/revoke",
    ):
        assert expected in raw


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
    runner = _load_runner_module()
    assert runner.validate_duration_minutes(1) == 1
    assert (
        runner.validate_duration_minutes(runner.MAX_DURATION_MINUTES)
        == runner.MAX_DURATION_MINUTES
    )
    with pytest.raises(ValueError):
        runner.validate_duration_minutes(0)
    with pytest.raises(ValueError):
        runner.validate_duration_minutes(runner.MAX_DURATION_MINUTES + 1)
