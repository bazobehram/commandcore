"""Unit tests for GitHub App event-driven release & signing dispatcher."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location(
    "dispatch_deploy_workflow",
    Path(__file__).resolve().parents[1] / "scripts/dispatch_deploy_workflow.py",
)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def _all_green_checks(sha: str) -> list[dict]:
    return [
        {
            "name": name,
            "head_sha": sha,
            "status": "completed",
            "conclusion": "success",
            "app": {"slug": "github-actions"},
        }
        for name in sorted(mod.REQUIRED_CI_CHECKS)
    ]


def test_server_only_merge_dispatches_admission_never_signing():
    sha = "a" * 40
    calls: list[tuple[str, str, dict | None]] = []

    def fake_api(path: str, token: str, *, method: str = "GET", body=None):
        calls.append((method, path, body))
        if path == f"/repos/{mod.PUBLIC_REPO}/git/ref/heads/main":
            return 200, {"object": {"sha": sha}}
        if "/check-runs" in path:
            return 200, {
                "total_count": len(mod.REQUIRED_CI_CHECKS),
                "check_runs": _all_green_checks(sha),
            }
        if "ghcr-publish.yml/runs" in path:
            return 200, {
                "workflow_runs": [
                    {
                        "id": 101,
                        "head_sha": sha,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "run_number": 5,
                        "run_attempt": 1,
                    }
                ]
            }
        if "/workflows/unsigned-" in path:
            return 200, {"workflow_runs": []}
        if path.endswith("/dispatches"):
            return 204, {}
        raise AssertionError(f"unexpected call {method} {path}")

    with (
        mock.patch.object(mod, "github_api", side_effect=fake_api),
        mock.patch.object(
            mod,
            "mint_scoped_deploy_token",
            return_value=("ghs_short_lived", "commandcore-release-dispatch", 999999),
        ),
        mock.patch.object(mod, "revoke_installation_token") as revoke,
    ):
        res = mod.evaluate_and_dispatch(
            commit=sha,
            version="0.9.3",
            public_token="ghs_pub",
            app_id="5948627",
            app_private_key_pem="DUMMY",
            live_version_fn=lambda: "0.9.3",
        )
    assert res["status"] == "dispatched"
    assert res["dispatched"] == ["shared-release-request.yml"]
    revoke.assert_called_once_with("ghs_short_lived")


def test_incomplete_ci_waits_without_minting_deploy_token():
    sha = "b" * 40
    checks = _all_green_checks(sha)[:-1]  # missing one check

    def fake_api(path: str, token: str, *, method: str = "GET", body=None):
        if path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": sha}}
        if "/check-runs" in path:
            return 200, {"total_count": len(checks), "check_runs": checks}
        raise AssertionError(path)

    with (
        mock.patch.object(mod, "github_api", side_effect=fake_api),
        mock.patch.object(mod, "mint_scoped_deploy_token") as mint,
    ):
        res = mod.evaluate_and_dispatch(
            commit=sha,
            version="0.9.3",
            public_token="ghs_pub",
            app_id="5948627",
            app_private_key_pem="DUMMY",
        )
    assert res["status"] == "awaiting_required_ci_checks"
    assert res["dispatched"] == []
    mint.assert_not_called()


def test_native_release_with_newer_version_dispatches_both_and_revokes_token():
    sha = "c" * 40
    dispatches: list[tuple[str, dict]] = []

    def fake_api(path: str, token: str, *, method: str = "GET", body=None):
        if path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": sha}}
        if "/check-runs" in path:
            return 200, {
                "total_count": len(mod.REQUIRED_CI_CHECKS),
                "check_runs": _all_green_checks(sha),
            }
        if "ghcr-publish.yml/runs" in path:
            return 200, {
                "workflow_runs": [
                    {
                        "id": 200,
                        "head_sha": sha,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "run_number": 9,
                        "run_attempt": 1,
                    }
                ]
            }
        if "unsigned-linux-native-candidate.yml/runs" in path:
            return 200, {
                "workflow_runs": [
                    {
                        "id": 301,
                        "head_sha": sha,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "run_number": 1,
                        "run_attempt": 1,
                    }
                ]
            }
        if "unsigned-linux-arm64-candidate.yml/runs" in path:
            return 200, {
                "workflow_runs": [
                    {
                        "id": 302,
                        "head_sha": sha,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "run_number": 1,
                        "run_attempt": 1,
                    }
                ]
            }
        if "unsigned-windows-native-candidate.yml/runs" in path:
            return 200, {
                "workflow_runs": [
                    {
                        "id": 303,
                        "head_sha": sha,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "run_number": 1,
                        "run_attempt": 1,
                    }
                ]
            }
        if "sign-native-release.yml/runs" in path:
            return 200, {"workflow_runs": []}
        if path.endswith("/dispatches"):
            dispatches.append((path, body))
            return 204, {}
        raise AssertionError(path)

    with (
        mock.patch.object(mod, "github_api", side_effect=fake_api),
        mock.patch.object(
            mod,
            "mint_scoped_deploy_token",
            return_value=("ghs_short", "commandcore-release-dispatch", 999999),
        ),
        mock.patch.object(mod, "revoke_installation_token") as revoke,
    ):
        res = mod.evaluate_and_dispatch(
            commit=sha,
            version="0.9.4",
            public_token="ghs_pub",
            app_id="5948627",
            app_private_key_pem="DUMMY",
            live_version_fn=lambda: "0.9.3",
        )
    assert res["status"] == "dispatched"
    assert res["dispatched"] == [
        "shared-release-request.yml",
        "sign-native-release.yml",
    ]
    assert len(dispatches) == 2
    sign_body = dispatches[1][1]
    assert sign_body["ref"] == "main"
    assert sign_body["inputs"]["version"] == "0.9.4"
    assert sign_body["inputs"]["test_mode"] == "false"
    assert sign_body["inputs"]["linux_x86_run_id"] == "301"
    revoke.assert_called_once_with("ghs_short")


def test_stale_commit_never_dispatches():
    def fake_api(path: str, token: str, *, method: str = "GET", body=None):
        if path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": "f" * 40}}
        raise AssertionError(path)

    with mock.patch.object(mod, "github_api", side_effect=fake_api):
        res = mod.evaluate_and_dispatch(
            commit="a" * 40,
            version="0.9.4",
            public_token="ghs_pub",
            app_id="5948627",
            app_private_key_pem="DUMMY",
        )
    assert res["status"] == "skipped_stale_commit"
    assert res["dispatched"] == []


def test_release_dispatch_workflow_uses_github_app_not_pat():
    wf = (
        Path(__file__).resolve().parents[1] / ".github/workflows/release-dispatch.yml"
    ).read_text()
    assert "DEPLOY_DISPATCH_APP_ID" in wf
    assert "DEPLOY_DISPATCH_APP_PRIVATE_KEY" in wf
    assert "DEPLOY_DISPATCH_TOKEN" not in wf
    assert "environment: ghcr-publish" in wf
    assert "pull_request:" not in wf


def test_dedicated_dispatch_app_rejects_broad_permissions_and_primary_bot():
    good = {
        "id": 12345,
        "app_slug": "commandcore-release-dispatch",
        "repository_selection": "selected",
        "suspended_at": None,
        "permissions": {"actions": "write", "metadata": "read"},
    }
    assert mod.verify_dedicated_dispatch_installation(good) == (
        12345,
        "commandcore-release-dispatch",
    )

    for field, bad_val in (
        ("app_slug", "commandercore-bot"),
        ("repository_selection", "all"),
        ("permissions", {"actions": "write", "contents": "write", "metadata": "read"}),
        ("suspended_at", "2026-12-10T00:00:00Z"),
    ):
        bad = dict(good, **{field: bad_val})
        try:
            mod.verify_dedicated_dispatch_installation(bad)
            raise AssertionError(f"expected rejection for {field}={bad_val}")
        except RuntimeError:
            pass
