"""Plan and report bounded, loopback-only hosted Device Lab lifecycle tests."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
from pathlib import Path

PROFILES = ("READ_ONLY", "STANDARD")
TARGETS = (
    ("ubuntu-22.04-x64", "ubuntu-22.04", "linux", "x86_64", "22.04"),
    ("ubuntu-24.04-x64", "ubuntu-24.04", "linux", "x86_64", "24.04"),
    ("ubuntu-26.04-x64", "ubuntu-26.04", "linux", "x86_64", "26.04"),
    ("ubuntu-22.04-arm64", "ubuntu-22.04-arm", "linux", "arm64", "22.04"),
    ("ubuntu-24.04-arm64", "ubuntu-24.04-arm", "linux", "arm64", "24.04"),
    ("ubuntu-26.04-arm64", "ubuntu-26.04-arm", "linux", "arm64", "26.04"),
    ("windows-server-2022-x64", "windows-2022", "windows", "x86_64", "20348"),
    ("windows-server-2025-x64", "windows-2025", "windows", "x86_64", "26100"),
)
CATALOG = {
    target: {
        "target": target,
        "runs_on": runs_on,
        "platform": system,
        "architecture": architecture,
        "expected_os_version": version,
        "is_windows": system == "windows",
    }
    for target, runs_on, system, architecture, version in TARGETS
}
ALIASES = {
    "linux-x86_64": "ubuntu-24.04-x64",
    "linux-arm64": "ubuntu-22.04-arm64",
    "windows-x64": "windows-server-2025-x64",
}
CORE = tuple(ALIASES.values())
CHECKS = (
    "signed_manifest_verified",
    "tampered_binary_rejected",
    "update_trust_configured",
    "read_only_enforced",
    "untrusted_update_rejected",
    "revocation_blocks_reconnect",
)
LIMITS = (
    "isolated loopback native-agent lifecycle; not the complete public Add Device installer",
    "no interactive sudo/UAC approval, desktop login/reboot, or physical hardware evidence",
    "FULL_CONTROL, macOS, Android, Windows ARM64, and non-Ubuntu Linux are not covered by this matrix",
)


def plan(target: str, profile: str) -> list[dict]:
    if profile not in PROFILES:
        raise ValueError("unsupported permission profile")
    if target == "all":
        ids = tuple(CATALOG)
    elif target == "core":
        ids = CORE
    else:
        target = ALIASES.get(target, target)
        if target not in CATALOG:
            raise ValueError("unknown device target")
        ids = (target,)
    return [dict(CATALOG[i]) for i in ids]


def installed_os() -> dict:
    system = platform.system().lower()
    raw_arch = platform.machine().lower()
    arch = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }.get(raw_arch, raw_arch)
    version = ""
    os_name = platform.system()
    if system == "linux":
        release = platform.freedesktop_os_release()
        os_name, version = release.get("ID", ""), release.get("VERSION_ID", "")
    elif system == "windows":
        info = platform.win32_ver()
        os_name, version = info[0], info[1].split(".")[-1]
    return {
        "platform": system,
        "architecture": arch,
        "os_name": os_name,
        "os_version": version,
        "kernel": platform.release(),
        "runner_image": os.environ.get("ImageOS", ""),
        "runner_image_version": os.environ.get("ImageVersion", ""),
    }


def validate_report(
    target: str,
    profile: str,
    commit: str,
    observed: dict,
    lifecycle: dict | None,
    job_status: str,
) -> dict:
    spec = CATALOG[target]
    if profile not in PROFILES or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid profile or source commit")
    out = {
        "schema_version": 1,
        "target": target,
        "source_commit": commit,
        "requested_profile": profile,
        "runner_label": spec["runs_on"],
        "observed": observed,
        "agent_version": None,
        "status": "FAIL",
        "checks": {},
        "reason": "",
        "limits": list(LIMITS),
    }
    if job_status != "success":
        out["reason"] = f"runner job {job_status}; lifecycle acceptance not established"
        return out
    if not lifecycle:
        out["reason"] = "lifecycle report missing"
        return out
    if (
        observed.get("platform"),
        observed.get("architecture"),
        observed.get("os_version"),
    ) != (spec["platform"], spec["architecture"], spec["expected_os_version"]) or (
        spec["platform"] == "linux" and observed.get("os_name") != "ubuntu"
    ):
        out["reason"] = "observed OS or architecture does not match requested target"
        return out
    if (
        (
            lifecycle.get("platform"),
            lifecycle.get("architecture"),
            lifecycle.get("profile"),
        )
        != (spec["platform"], spec["architecture"], profile)
        or lifecycle.get("mode") != "matrix"
        or lifecycle.get("status") != "PASS"
    ):
        out["reason"] = "lifecycle result does not match requested target/profile"
        return out
    version = lifecycle.get("version")
    if not isinstance(version, str) or not re.fullmatch(
        r"[0-9A-Za-z.+-]{1,64}", version
    ):
        out["reason"] = "invalid or missing agent version"
        return out
    out["agent_version"] = version
    out["checks"] = {name: lifecycle.get(name) is True for name in CHECKS}
    out["checks"]["standard_exec_verified"] = (
        lifecycle.get("standard_exec_verified") is True
        if profile == "STANDARD"
        else None
    )
    generation = lifecycle.get("key_rotation_generation")
    out["checks"]["key_rotation_verified"] = type(generation) is int and generation >= 2
    if any(value is False for value in out["checks"].values()):
        out["reason"] = "one or more required lifecycle checks not proven"
        return out
    out["status"] = "PASS"
    return out


def summarize(
    expected: list[dict], commit: str, profile: str, reports: list[dict]
) -> dict:
    expected_ids = [target["target"] for target in expected]
    if len(expected_ids) != len(set(expected_ids)) or any(
        i not in CATALOG for i in expected_ids
    ):
        raise ValueError("invalid expected matrix")
    by_id: dict[str, list[dict]] = {}
    for report in reports:
        by_id.setdefault(report.get("target", ""), []).append(report)
    rows = []
    for target in expected_ids:
        matches = by_id.get(target, [])
        if not matches:
            rows.append(
                {
                    "target": target,
                    "status": "NOT_TESTED",
                    "reason": "evidence artifact missing",
                }
            )
        elif (
            len(matches) != 1
            or matches[0].get("schema_version") != 1
            or (
                matches[0].get("source_commit"),
                matches[0].get("requested_profile"),
                matches[0].get("runner_label"),
            )
            != (commit, profile, CATALOG[target]["runs_on"])
        ):
            rows.append(
                {
                    "target": target,
                    "status": "FAIL",
                    "reason": "duplicate or mismatched evidence",
                }
            )
        else:
            row = matches[0]
            if row.get("status") not in ("PASS", "FAIL"):
                row = {
                    "target": target,
                    "status": "FAIL",
                    "reason": "invalid evidence status",
                }
            elif row["status"] == "PASS":
                spec = CATALOG[target]
                observed = row.get("observed")
                checks = row.get("checks")
                required = set(CHECKS) | {
                    "standard_exec_verified",
                    "key_rotation_verified",
                }
                version = row.get("agent_version")
                if (
                    not isinstance(observed, dict)
                    or (
                        observed.get("platform"),
                        observed.get("architecture"),
                        observed.get("os_version"),
                    )
                    != (
                        spec["platform"],
                        spec["architecture"],
                        spec["expected_os_version"],
                    )
                    or (
                        spec["platform"] == "linux"
                        and observed.get("os_name") != "ubuntu"
                    )
                    or not isinstance(version, str)
                    or not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version)
                    or not isinstance(checks, dict)
                    or set(checks) != required
                    or any(
                        checks[k] is not True
                        for k in required - {"standard_exec_verified"}
                    )
                    or checks["standard_exec_verified"]
                    is not (True if profile == "STANDARD" else None)
                ):
                    row = {
                        "target": target,
                        "status": "FAIL",
                        "reason": "incomplete PASS evidence",
                    }
            rows.append(row)
    unexpected = sorted(set(by_id) - set(expected_ids))
    return {
        "schema_version": 1,
        "source_commit": commit,
        "profile": profile,
        "status": "PASS"
        if rows and not unexpected and all(r["status"] == "PASS" for r in rows)
        else "FAIL",
        "targets": rows,
        "unexpected_targets": unexpected,
        "limits": list(LIMITS),
    }


def write_summary(report: dict) -> None:
    def safe(value) -> str:
        return (
            str(value or "")
            .replace("|", "/")
            .replace("\n", " ")
            .replace("\r", " ")[:180]
        )

    lines = [
        "## Device Lab: " + report["status"],
        "",
        f"Source: `{report['source_commit']}` — profile: `{report['profile']}`",
        "",
        "| Target | Observed OS / arch | Agent | Result | Reason |",
        "|---|---|---|---|---|",
    ]
    for row in report["targets"]:
        observed = row.get("observed", {})
        lines.append(
            "| "
            + " | ".join(
                safe(v)
                for v in (
                    row["target"],
                    " ".join(
                        str(observed.get(k, ""))
                        for k in ("os_name", "os_version", "architecture")
                    ),
                    row.get("agent_version"),
                    row["status"],
                    row.get("reason"),
                )
            )
            + " |"
        )
    lines += ["", "Evidence boundary:"] + ["- " + limit for limit in LIMITS]
    if report["unexpected_targets"]:
        lines += [
            "Unexpected reports: " + ", ".join(map(safe, report["unexpected_targets"]))
        ]
    rendered = "\n".join(lines) + "\n"
    print(rendered)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(rendered)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--target", required=True)
    p.add_argument("--profile", required=True)
    r = sub.add_parser("record")
    r.add_argument("--target", required=True, choices=CATALOG)
    r.add_argument("--profile", required=True, choices=PROFILES)
    r.add_argument("--commit", required=True)
    r.add_argument("--job-status", required=True)
    r.add_argument("--lifecycle", type=Path, required=True)
    r.add_argument("--output", type=Path, required=True)
    s = sub.add_parser("summary")
    s.add_argument("--expected", required=True)
    s.add_argument("--profile", required=True, choices=PROFILES)
    s.add_argument("--commit", required=True)
    s.add_argument("--reports", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "plan":
        print(
            "include="
            + json.dumps(plan(args.target, args.profile), separators=(",", ":"))
        )
        print("profile=" + args.profile)
        return 0
    if args.action == "record":
        try:
            lifecycle = json.loads(args.lifecycle.read_text(encoding="utf-8"))
            if not isinstance(lifecycle, dict):
                lifecycle = None
        except (OSError, ValueError):
            lifecycle = None
        report = validate_report(
            args.target,
            args.profile,
            args.commit,
            installed_os(),
            lifecycle,
            args.job_status,
        )
    else:
        reports = []
        for path in sorted(args.reports.rglob("evidence.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    reports.append(raw)
            except (OSError, ValueError):
                continue
        report = summarize(
            json.loads(args.expected), args.commit, args.profile, reports
        )
        write_summary(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
