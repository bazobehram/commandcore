"""Fail-closed release change classifier for CommandCore CI/CD paths.

Separates documentation-only changes, server/UI/site changes (no native signing
required), and native agent/installer changes (requiring immutable SemVer and
signed release publication). Any unrecognized path fails closed to the stricter
deployment path rather than silently skipping checks.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable

DOCS_ONLY_PREFIXES = ("docs/", "assets/")
DOCS_ONLY_EXACT = {
    "ROADMAP.md",
    "AGENTS.md",
    "README.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "LICENSE",
}

NATIVE_SHARED_PREFIXES = ("agent/rust/",)
NATIVE_SHARED_EXACT = {
    "VERSION",
    "rust-toolchain.toml",
    "apps/server/commandcore_server/distribution.py",
    "scripts/verify_native_agent_release.py",
}
NATIVE_LINUX_EXACT = {
    "install/linux.sh",
    "install/uninstall-linux.sh",
    "scripts/package_unsigned_native_candidate.py",
    "scripts/prepare_linux_release_review.py",
    "scripts/rust_agent_smoke.py",
    ".github/workflows/unsigned-linux-native-candidate.yml",
    ".github/workflows/unsigned-linux-arm64-candidate.yml",
}
NATIVE_WINDOWS_EXACT = {
    "install/windows.ps1",
    "install/uninstall-windows.ps1",
    "scripts/package_unsigned_windows_candidate.py",
    "scripts/prepare_windows_release_review.py",
    "scripts/verify_windows_helper_probe_release.py",
    "scripts/windows_full_control_lifecycle_smoke.ps1",
    ".github/workflows/unsigned-windows-native-candidate.yml",
}
SERVER_PREFIXES = (
    "apps/server/",
    "apps/web/",
    "apps/workspace-angular/",
    "apps/identity/",
    "deploy/public/site/",
    "scripts/build_public_site.py",
    "scripts/package_workspace_release.py",
    "Dockerfile",
    "docker-compose.yml",
    "pyproject.toml",
    ".env.example",
)


def _is_docs_only(path: str) -> bool:
    return path in DOCS_ONLY_EXACT or path.startswith(DOCS_ONLY_PREFIXES)


def _touches_native_linux(path: str) -> bool:
    return (
        path in NATIVE_SHARED_EXACT
        or path in NATIVE_LINUX_EXACT
        or path.startswith(NATIVE_SHARED_PREFIXES)
    )


def _touches_native_windows(path: str) -> bool:
    return (
        path in NATIVE_SHARED_EXACT
        or path in NATIVE_WINDOWS_EXACT
        or path.startswith(NATIVE_SHARED_PREFIXES)
    )


def _touches_server(path: str) -> bool:
    return any(path == prefix or path.startswith(prefix) for prefix in SERVER_PREFIXES)


def classify_paths(paths: Iterable[str]) -> dict[str, object]:
    cleaned = sorted({p.strip().lstrip("./") for p in paths if p and p.strip()})
    if not cleaned:
        return {
            "category": "fail_closed_unknown",
            "build_server_image": True,
            "build_native_linux": True,
            "build_native_windows": True,
            "requires_native_signing": True,
            "reuse_signed_agents": False,
            "paths": [],
        }
    if all(_is_docs_only(p) for p in cleaned):
        return {
            "category": "docs_only",
            "build_server_image": False,
            "build_native_linux": False,
            "build_native_windows": False,
            "requires_native_signing": False,
            "reuse_signed_agents": True,
            "paths": cleaned,
        }

    native_linux = any(_touches_native_linux(p) for p in cleaned)
    native_windows = any(_touches_native_windows(p) for p in cleaned)
    server = any(_touches_server(p) for p in cleaned)

    # Any path not recognized as docs/server/tests/workflows/native fails closed
    # to requiring a server image build so runtime changes are never skipped.
    known_non_runtime = (
        "tests/",
        ".github/",
        "scripts/",
        "Makefile",
        "agent/commandcore_agent/",
        "agent/pyproject.toml",
    )
    unclassified = [
        p
        for p in cleaned
        if not (
            _is_docs_only(p)
            or _touches_native_linux(p)
            or _touches_native_windows(p)
            or _touches_server(p)
            or any(p == k or p.startswith(k) for k in known_non_runtime)
        )
    ]
    if unclassified:
        server = True

    requires_signing = native_linux or native_windows
    if requires_signing and server:
        category = "coordinated"
    elif native_linux and native_windows:
        category = "native_all"
    elif native_linux:
        category = "native_linux"
    elif native_windows:
        category = "native_windows"
    else:
        category = "server_only"

    return {
        "category": category,
        "build_server_image": bool(not requires_signing or server),
        "build_native_linux": native_linux,
        "build_native_windows": native_windows,
        "requires_native_signing": requires_signing,
        "reuse_signed_agents": not requires_signing,
        "unclassified_paths": unclassified,
        "paths": cleaned,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="Changed repository paths")
    args = parser.parse_args(argv)
    raw = list(args.paths)
    if not raw and not sys.stdin.isatty():
        raw = sys.stdin.read().splitlines()
    print(json.dumps(classify_paths(raw), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
