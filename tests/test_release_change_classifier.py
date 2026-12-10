"""Verify fail-closed CI/CD release change classification."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "classify_release_change", REPO_ROOT / "scripts/classify_release_change.py"
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_docs_only_skips_image_and_native_builds() -> None:
    res = MOD.classify_paths(["ROADMAP.md", "docs/SELF_HOSTING.md", "README.md"])
    assert res["category"] == "docs_only"
    assert res["build_server_image"] is False
    assert res["build_native_linux"] is False
    assert res["build_native_windows"] is False
    assert res["requires_native_signing"] is False
    assert res["reuse_signed_agents"] is True


def test_server_and_workspace_changes_reuse_signed_agents() -> None:
    res = MOD.classify_paths(
        [
            "apps/server/commandcore_server/main.py",
            "apps/workspace-angular/src/app/app.ts",
            "deploy/public/site/index.html",
        ]
    )
    assert res["category"] == "server_only"
    assert res["build_server_image"] is True
    assert res["build_native_linux"] is False
    assert res["build_native_windows"] is False
    assert res["requires_native_signing"] is False
    assert res["reuse_signed_agents"] is True


def test_windows_only_installer_triggers_only_windows_native() -> None:
    res = MOD.classify_paths(["install/uninstall-windows.ps1"])
    assert res["category"] == "native_windows"
    assert res["build_native_linux"] is False
    assert res["build_native_windows"] is True
    assert res["requires_native_signing"] is True


def test_linux_only_installer_triggers_only_linux_native() -> None:
    res = MOD.classify_paths(["install/linux.sh"])
    assert res["category"] == "native_linux"
    assert res["build_native_linux"] is True
    assert res["build_native_windows"] is False
    assert res["requires_native_signing"] is True


def test_shared_rust_agent_and_server_change_is_coordinated() -> None:
    res = MOD.classify_paths(
        [
            "agent/rust/src/client.rs",
            "apps/server/commandcore_server/agent_gateway.py",
            "VERSION",
        ]
    )
    assert res["category"] == "coordinated"
    assert res["build_server_image"] is True
    assert res["build_native_linux"] is True
    assert res["build_native_windows"] is True
    assert res["requires_native_signing"] is True


def test_empty_or_unrecognized_paths_fail_closed() -> None:
    empty = MOD.classify_paths([])
    assert empty["category"] == "fail_closed_unknown"
    assert empty["requires_native_signing"] is True
    assert empty["build_server_image"] is True

    unknown = MOD.classify_paths(["unexpected/runtime_file.dat"])
    assert unknown["build_server_image"] is True
    assert unknown["unclassified_paths"] == ["unexpected/runtime_file.dat"]
