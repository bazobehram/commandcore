"""Pre-merge path acceptance check for routine CommandCore deployments.

This is a conservative CI preflight for the current reviewed release contract,
not a production authorization mechanism. Netti remains the authoritative
gate; genuinely new runtime paths need an intentional contract review.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

SHA = re.compile(r"[0-9a-f]{40}")
DIRECTORIES = (
    "apps/server/",
    "apps/web/",
    "apps/workspace-angular/",
    "agent/",
    "install/",
    "deploy/public/site/",
    "docs/",
    "packages/",
    "tests/",
    "assets/",
    "apps/identity/",
    ".github/workflows/",
)
EXACT = frozenset(
    {
        "LICENSE",
        "NOTICE",
        "pyproject.toml",
        "VERSION",
        "ROADMAP.md",
        "AGENTS.md",
        "README.md",
        ".env.example",
        "docker-compose.yml",
        "scripts/build_public_site.py",
        "scripts/check_dco.py",
        "scripts/installer_smoke.py",
        "scripts/integration_smoke.py",
        "scripts/classify_release_change.py",
        "scripts/dispatch_deploy_workflow.py",
        "scripts/mcp_release_gate.py",
        "scripts/package_workspace_release.py",
        "scripts/oauth_smoke.py",
        "scripts/panel_smoke.py",
        "scripts/rust_agent_smoke.py",
        "scripts/ui_smoke.py",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "Dockerfile",
        "Makefile",
        "SECURITY.md",
        "THIRD_PARTY_NOTICES.md",
    }
)
REVIEWED_SCRIPT_PREFIXES = (
    "scripts/package_unsigned_",
    "scripts/browser_",
    "scripts/prepare_",
    "scripts/sign_release_bundle_",
    "scripts/verify_",
    "scripts/windows_",
)
LEGACY_CI_ONLY = frozenset(
    {
        "scripts/android_device_lab.py",
        "scripts/device_lab_matrix.py",
        "scripts/device_lab_onboarding.py",
        "scripts/enrollment_smoke.py",
        "scripts/linux_complete_uninstall_smoke.sh",
        "scripts/macos_device_lab.py",
        "scripts/rust_full_control_smoke.py",
    }
)


def valid_path(path: str) -> bool:
    return (
        bool(path)
        and "\\" not in path
        and not path.startswith("/")
        and all(p not in ("", ".", "..") for p in path.split("/"))
        and not any(ord(c) < 32 or ord(c) == 127 for c in path)
    )


def normal_path(path: str) -> bool:
    return valid_path(path) and (
        path in EXACT
        or path.startswith(DIRECTORIES)
        or path.startswith(REVIEWED_SCRIPT_PREFIXES)
    )


def parse_name_status(raw: bytes) -> list[tuple[str, tuple[str, ...]]]:
    if not raw:
        return []
    if not raw.endswith(b"\0"):
        raise ValueError("truncated name-status diff")
    tokens = raw[:-1].decode("utf-8", errors="strict").split("\0")
    changes = []
    cursor = 0
    while cursor < len(tokens):
        status = tokens[cursor]
        cursor += 1
        if status in ("A", "M", "D", "T"):
            count = 1
        elif re.fullmatch(r"[RC][0-9]{1,3}", status) and 0 <= int(status[1:]) <= 100:
            count = 2
        else:
            raise ValueError("unexpected Git change status")
        if cursor + count > len(tokens):
            raise ValueError("incomplete Git path change")
        paths = tuple(tokens[cursor : cursor + count])
        cursor += count
        if not all(valid_path(p) for p in paths):
            raise ValueError("invalid Git path")
        changes.append((status, paths))
    return changes


def rejected_changes(changes: list[tuple[str, tuple[str, ...]]]) -> list[str]:
    errors = []
    for status, paths in changes:
        # New CI helpers belong in tests/. Legacy reviewed entry points are
        # allowed to be added/modified only, not silently renamed or removed.
        if status in ("A", "M") and len(paths) == 1 and paths[0] in LEGACY_CI_ONLY:
            continue
        if status == "T" or not all(normal_path(p) for p in paths):
            errors.append(status + " " + " -> ".join(paths))
    return errors


def check_git(base: str, head: str) -> list[str]:
    if not all(isinstance(x, str) and SHA.fullmatch(x) for x in (base, head)):
        raise ValueError("exact Git commit SHAs required")
    if subprocess.run(["git", "merge-base", "--is-ancestor", base, head]).returncode:
        raise ValueError("candidate must include the exact current base")
    raw = subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "diff",
            "--no-ext-diff",
            "--name-status",
            "-z",
            "-M",
            "-C",
            base,
            head,
            "--",
        ]
    )
    return rejected_changes(parse_name_status(raw))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", required=True)
    p.add_argument("--head", required=True)
    a = p.parse_args()
    try:
        rejected = check_git(a.base, a.head)
    except (ValueError, subprocess.SubprocessError, UnicodeError) as exc:
        print(f"Routine deployment preflight blocked: {exc}", file=sys.stderr)
        return 1
    if rejected:
        print(
            "Routine deployment preflight blocked: changed paths require scope review.",
            file=sys.stderr,
        )
        for item in rejected:
            print(item, file=sys.stderr)
        print(
            "Place new CI-only helpers under tests/ when possible. Do not bypass release admission.",
            file=sys.stderr,
        )
        return 1
    print("Routine deployment path preflight passed (not production authorization).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
