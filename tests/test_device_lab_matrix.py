"""Test planner and evidence semantics without contacting any live device."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/device_lab_matrix.py"
spec = importlib.util.spec_from_file_location("device_lab_matrix", SCRIPT)
assert spec and spec.loader
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
SHA = "a" * 40
TARGET = "ubuntu-24.04-x64"


def observed(target=TARGET):
    spec = lab.CATALOG[target]
    return {
        "platform": spec["platform"],
        "architecture": spec["architecture"],
        "os_name": "ubuntu" if spec["platform"] == "linux" else "Windows",
        "os_version": spec["expected_os_version"],
        "kernel": "fixture",
        "runner_image": "fixture",
        "runner_image_version": "fixture",
    }


def lifecycle(target=TARGET, profile="STANDARD"):
    spec = lab.CATALOG[target]
    return dict(
        platform=spec["platform"],
        architecture=spec["architecture"],
        profile=profile,
        mode="matrix",
        status="PASS",
        version="0.9.6",
        standard_exec_verified=profile == "STANDARD",
        key_rotation_generation=2,
        **{k: True for k in lab.CHECKS},
    )


def make_report(target=TARGET, profile="STANDARD", **overrides):
    args = {
        "target": target,
        "profile": profile,
        "commit": SHA,
        "observed": observed(target),
        "lifecycle": lifecycle(target, profile),
        "job_status": "success",
    }
    return lab.validate_report(**(args | overrides))


def test_exact_catalog_and_aliases():
    all_targets = lab.plan("all", "STANDARD")
    assert len(all_targets) == 8
    assert len({row["target"] for row in all_targets}) == 8
    assert len({row["runs_on"] for row in all_targets}) == 8
    assert {row["runs_on"] for row in all_targets} == {
        "ubuntu-22.04",
        "ubuntu-24.04",
        "ubuntu-26.04",
        "ubuntu-22.04-arm",
        "ubuntu-24.04-arm",
        "ubuntu-26.04-arm",
        "windows-2022",
        "windows-2025",
    }
    assert len(lab.plan("core", "READ_ONLY")) == 3
    for alias, target in lab.ALIASES.items():
        assert lab.plan(alias, "STANDARD") == lab.plan(target, "STANDARD")


@pytest.mark.parametrize(
    "target", ["macos", "android", "windows-arm64", "self-hosted", ""]
)
def test_reject_unknown_or_unimplemented_target(target):
    with pytest.raises(ValueError):
        lab.plan(target, "STANDARD")


def test_reject_full_control():
    with pytest.raises(ValueError):
        lab.plan("all", "FULL_CONTROL")


@pytest.mark.parametrize("target", list(lab.CATALOG))
@pytest.mark.parametrize("profile", ["READ_ONLY", "STANDARD"])
def test_valid_evidence(target, profile):
    report = make_report(target, profile)
    assert report["status"] == "PASS"
    assert report["checks"]["standard_exec_verified"] is (
        True if profile == "STANDARD" else None
    )
    assert report["source_commit"] == SHA
    assert report["agent_version"] == "0.9.6"


@pytest.mark.parametrize(
    "patch",
    [
        {"architecture": "arm64"},
        {"platform": "windows"},
        {"os_version": "22.04"},
        {"os_name": "debian"},
    ],
)
def test_wrong_actual_platform_fails(patch):
    report = make_report(observed=observed() | patch)
    assert report["status"] == "FAIL"


@pytest.mark.parametrize(
    "patch",
    [
        {"signed_manifest_verified": False},
        {"read_only_enforced": False},
        {"standard_exec_verified": False},
        {"key_rotation_generation": 1},
        {"version": ""},
        {"profile": "READ_ONLY"},
        {"architecture": "arm64"},
        {"mode": "launch"},
        {"status": "FAIL"},
    ],
)
def test_required_check_failures_not_green(patch):
    assert make_report(lifecycle=lifecycle() | patch)["status"] == "FAIL"


def test_missing_report_and_failed_job():
    assert make_report(lifecycle=None)["status"] == "FAIL"
    assert make_report(job_status="failure")["status"] == "FAIL"
    assert make_report(job_status="cancelled")["status"] == "FAIL"


def test_summary_requires_all_exact_evidence():
    expected = lab.plan("core", "STANDARD")
    reports = [make_report(t["target"]) for t in expected]
    assert lab.summarize(expected, SHA, "STANDARD", reports)["status"] == "PASS"
    missing = lab.summarize(expected, SHA, "STANDARD", reports[:-1])
    assert (
        missing["status"] == "FAIL" and missing["targets"][-1]["status"] == "NOT_TESTED"
    )
    stale = reports[0] | {"source_commit": "b" * 40}
    assert (
        lab.summarize(expected, SHA, "STANDARD", [stale] + reports[1:])["status"]
        == "FAIL"
    )
    assert (
        lab.summarize(expected, SHA, "STANDARD", reports + [reports[0]])["status"]
        == "FAIL"
    )
    assert (
        lab.summarize(
            expected, SHA, "STANDARD", reports + [make_report("ubuntu-26.04-arm64")]
        )["status"]
        == "FAIL"
    )
    incomplete = reports[0] | {"checks": {}}
    assert (
        lab.summarize(expected, SHA, "STANDARD", [incomplete] + reports[1:])["status"]
        == "FAIL"
    )


def test_workflow_dispatch_options_and_isolation():
    path = ROOT / ".github/workflows/ci-device-matrix.yml"
    config = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    inputs = config["on"]["workflow_dispatch"]["inputs"]
    assert set(inputs["target"]["options"]) == {
        "all",
        "core",
        *lab.CATALOG,
        *lab.ALIASES,
    }
    assert set(inputs["permission_profile"]["options"]) == set(lab.PROFILES)
    assert config["permissions"] == {"contents": "read"}
    assert "environment" not in config["jobs"]["device-matrix"]
    assert config["jobs"]["device-matrix"]["strategy"]["max-parallel"] == "4"
    assert "always()" in config["jobs"]["summarize-matrix"]["if"]
    assert "secrets." not in path.read_text()


def test_cli_plan_and_summary(tmp_path):
    run = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "plan",
            "--target",
            TARGET,
            "--profile",
            "READ_ONLY",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    first, second = run.stdout.splitlines()
    assert json.loads(first.removeprefix("include=")) == lab.plan(TARGET, "READ_ONLY")
    assert second == "profile=READ_ONLY"
    output = tmp_path / "summary.json"
    summary = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "summary",
            "--expected",
            json.dumps(lab.plan(TARGET, "READ_ONLY")),
            "--profile",
            "READ_ONLY",
            "--commit",
            SHA,
            "--reports",
            str(tmp_path),
            "--output",
            str(output),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert summary.returncode == 1
    assert json.loads(output.read_text())["targets"][0]["status"] == "NOT_TESTED"
