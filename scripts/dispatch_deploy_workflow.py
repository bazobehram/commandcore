"""Event-driven deployment & native-signing dispatcher using a GitHub App.

Replaces personal PATs and GitHub's throttled private-repo cron with short-lived
GitHub App installation tokens scoped strictly to `actions: write` on
`bazobehram/commandcore-deploy`, revoked immediately after dispatching.

Security invariants:
- Operates ONLY on exact current `refs/heads/main` HEAD of `bazobehram/commandcore`.
- Never uses a personal PAT.
- Mints a single-repo (`commandcore-deploy`), minimal-permission (`actions: write`)
  installation token and revokes it via `DELETE /installation/token` in `finally`.
- Server admission (`shared-release-request.yml`) is dispatched ONLY when all
  required exact-commit CI checks AND `Publish CommandCore image to GHCR` succeed.
- Native signing (`sign-native-release.yml`) is dispatched ONLY when all 3
  unsigned native candidate builds AND required CI checks succeed on current
  `main` AND `VERSION` is strictly newer (SemVer) than the live Production
  manifest (`https://commandcore.app/releases/agent/manifest.json`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

API = "https://api.github.com"
PUBLIC_REPO = "bazobehram/commandcore"
DEPLOY_OWNER = "bazobehram"
DEPLOY_REPO_NAME = "commandcore-deploy"
DEPLOY_REPO = f"{DEPLOY_OWNER}/{DEPLOY_REPO_NAME}"
LIVE_MANIFEST_URL = "https://commandcore.app/releases/agent/manifest.json"
USER_AGENT = "CommandCore-Release-Dispatcher/1.0"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?$")

REQUIRED_CI_CHECKS = frozenset(
    {
        "python (3.11)",
        "python (3.13)",
        "linux-full-control",
        "windows-core-candidate",
        "windows-account-preflight",
        "rust-agent-parity",
        "ui-widgets",
        "security",
        "public-repository-policy",
        "release-candidate",
        "reproducible-helper",
    }
)

NATIVE_CANDIDATE_WORKFLOWS = {
    "linux_x86_run_id": "unsigned-linux-native-candidate.yml",
    "linux_arm64_run_id": "unsigned-linux-arm64-candidate.yml",
    "windows_x64_run_id": "unsigned-windows-native-candidate.yml",
}


def parse_semver(version: str) -> tuple[int, int, int, int, int]:
    m = SEMVER_RE.fullmatch(version.strip())
    if not m:
        raise ValueError(f"invalid release version: {version!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if m.group(4) is None:
        return (major, minor, patch, 1, 0)
    return (major, minor, patch, 0, int(m.group(4)))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_app_jwt(app_id: str, private_key_pem: str, *, now: int | None = None) -> str:
    ts = int(time.time()) if now is None else now
    header = _b64url(
        json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode()
    )
    payload = _b64url(
        json.dumps(
            {"iat": ts - 60, "exp": ts + 300, "iss": str(app_id).strip()},
            separators=(",", ":"),
        ).encode()
    )
    message = f"{header}.{payload}".encode("ascii")
    with tempfile.NamedTemporaryFile(
        mode="wb", prefix="cc-app-", suffix=".pem", delete=False
    ) as tf:
        key_path = Path(tf.name)
        os.chmod(key_path, 0o600)
        tf.write(private_key_pem.encode("utf-8"))
    try:
        sig = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=message,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    finally:
        try:
            key_path.unlink()
        except OSError:
            pass
    return f"{header}.{payload}.{_b64url(sig)}"


def github_api(
    path: str,
    token: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"invalid GitHub API path: {path}")
    req = urllib.request.Request(
        API + path,
        method=method,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read(2_000_000)
        return resp.status, (json.loads(raw) if raw else {})


def fetch_live_manifest_version(url: str = LIVE_MANIFEST_URL) -> str:
    # Use curl so edge WAF never blocks Python-urllib User-Agent
    raw = subprocess.check_output(
        ["curl", "-fsSL", "-A", USER_AGENT, url],
        stderr=subprocess.DEVNULL,
        timeout=20,
    )
    doc = json.loads(raw.decode("utf-8"))
    ver = doc.get("version", "")
    parse_semver(ver)
    return ver


def all_required_checks_green(
    check_runs: list[dict], commit: str
) -> tuple[bool, list[str]]:
    relevant = [
        x
        for x in check_runs
        if x.get("head_sha") == commit
        and x.get("app", {}).get("slug") == "github-actions"
    ]
    missing_or_bad: list[str] = []
    for req_name in sorted(REQUIRED_CI_CHECKS):
        aliases = (
            ("ui-widgets", "browser-ui") if req_name == "ui-widgets" else (req_name,)
        )
        matches = [x for x in relevant if x.get("name") in aliases]
        if not matches or any(
            (x.get("status"), x.get("conclusion")) != ("completed", "success")
            for x in matches
        ):
            missing_or_bad.append(req_name)
    return (len(missing_or_bad) == 0), missing_or_bad


def latest_successful_run_id(workflow_runs: list[dict], commit: str) -> int | None:
    matching = [
        r
        for r in workflow_runs
        if r.get("head_sha") == commit
        and r.get("head_branch") == "main"
        and r.get("event") in ("push", "workflow_dispatch")
        and r.get("status") == "completed"
        and r.get("conclusion") == "success"
    ]
    if not matching:
        return None
    best = max(
        matching, key=lambda r: (r.get("run_number", 0), r.get("run_attempt", 0))
    )
    return int(best["id"])


ALLOWED_DISPATCH_APP_PERMISSIONS = {"actions": "write", "metadata": "read"}


def verify_dedicated_dispatch_installation(inst: dict[str, Any]) -> tuple[int, str]:
    """Fail closed if the dispatch GitHub App has broad permissions or wide repo access."""
    inst_id = int(inst["id"])
    app_slug = str(inst.get("app_slug") or "").strip()
    if not app_slug or app_slug == "commandercore-bot":
        raise RuntimeError(
            f"refusing non-dedicated dispatch GitHub App slug: {app_slug!r}"
        )
    if inst.get("suspended_at") is not None:
        raise RuntimeError("dispatch GitHub App installation is suspended")
    if inst.get("repository_selection") != "selected":
        raise RuntimeError(
            "dispatch GitHub App must use selected-repository installation scope"
        )
    perms = dict(inst.get("permissions") or {})
    if perms != ALLOWED_DISPATCH_APP_PERMISSIONS:
        raise RuntimeError(
            f"dispatch GitHub App must have strictly least-privilege permissions "
            f"{ALLOWED_DISPATCH_APP_PERMISSIONS}, got {perms}"
        )
    return inst_id, app_slug


def mint_scoped_deploy_token(app_id: str, private_key_pem: str) -> tuple[str, str, int]:
    jwt = sign_app_jwt(app_id, private_key_pem)
    _, inst = github_api(f"/repos/{DEPLOY_REPO}/installation", jwt)
    inst_id, app_slug = verify_dedicated_dispatch_installation(inst)
    _, tok_resp = github_api(
        f"/app/installations/{inst_id}/access_tokens",
        jwt,
        method="POST",
        body={
            "repositories": [DEPLOY_REPO_NAME],
            "permissions": {"actions": "write"},
        },
    )
    token = tok_resp["token"]
    _, repos_doc = github_api("/installation/repositories?per_page=100", token)
    repo_names = {r.get("full_name") for r in repos_doc.get("repositories", [])}
    if repos_doc.get("total_count") != 1 or repo_names != {DEPLOY_REPO}:
        revoke_installation_token(token)
        raise RuntimeError(
            f"dispatch GitHub App must be installed only on {DEPLOY_REPO}, got {sorted(repo_names)}"
        )
    perms = dict(tok_resp.get("permissions") or {})
    perms.pop("metadata", None)
    if perms != {"actions": "write"}:
        revoke_installation_token(token)
        raise RuntimeError(
            f"unexpected installation token permissions: {tok_resp.get('permissions')}"
        )
    return token, app_slug, inst_id


def revoke_installation_token(token: str) -> None:
    try:
        github_api("/installation/token", token, method="DELETE")
    except (urllib.error.URLError, OSError, ValueError):
        return


def evaluate_and_dispatch(
    *,
    commit: str,
    version: str,
    public_token: str,
    app_id: str,
    app_private_key_pem: str,
    live_version_fn=fetch_live_manifest_version,
) -> dict[str, Any]:
    if not SHA_RE.fullmatch(commit):
        raise ValueError(f"invalid commit SHA: {commit!r}")

    _, ref_doc = github_api(f"/repos/{PUBLIC_REPO}/git/ref/heads/main", public_token)
    main_head = ref_doc["object"]["sha"]
    if main_head != commit:
        return {
            "status": "skipped_stale_commit",
            "commit": commit,
            "main_head": main_head,
            "dispatched": [],
        }

    _, checks_doc = github_api(
        f"/repos/{PUBLIC_REPO}/commits/{commit}/check-runs?filter=latest&per_page=100",
        public_token,
    )
    if int(checks_doc.get("total_count", 0)) > 100:
        raise RuntimeError("incomplete check-runs page (>100)")
    checks_ok, missing_checks = all_required_checks_green(
        checks_doc.get("check_runs", []), commit
    )
    if not checks_ok:
        return {
            "status": "awaiting_required_ci_checks",
            "commit": commit,
            "missing_checks": missing_checks,
            "dispatched": [],
        }

    _, ghcr_doc = github_api(
        f"/repos/{PUBLIC_REPO}/actions/workflows/ghcr-publish.yml/runs?branch=main&head_sha={commit}&per_page=20",
        public_token,
    )
    ghcr_run_id = latest_successful_run_id(ghcr_doc.get("workflow_runs", []), commit)

    native_runs: dict[str, int] = {}
    for key, wf_file in NATIVE_CANDIDATE_WORKFLOWS.items():
        _, wf_doc = github_api(
            f"/repos/{PUBLIC_REPO}/actions/workflows/{wf_file}/runs?branch=main&head_sha={commit}&per_page=20",
            public_token,
        )
        rid = latest_successful_run_id(wf_doc.get("workflow_runs", []), commit)
        if rid is not None:
            native_runs[key] = rid

    should_dispatch_server = ghcr_run_id is not None
    should_dispatch_native = False
    live_version = None
    if len(native_runs) == len(NATIVE_CANDIDATE_WORKFLOWS):
        live_version = live_version_fn()
        if parse_semver(version) > parse_semver(live_version):
            should_dispatch_native = True

    if not should_dispatch_server and not should_dispatch_native:
        return {
            "status": "no_dispatch_needed",
            "commit": commit,
            "ghcr_run_id": ghcr_run_id,
            "native_runs_found": sorted(native_runs),
            "version": version,
            "live_version": live_version,
            "dispatched": [],
        }

    dispatched: list[str] = []
    deploy_token, app_slug, inst_id = mint_scoped_deploy_token(
        app_id, app_private_key_pem
    )
    try:
        if should_dispatch_server:
            github_api(
                f"/repos/{DEPLOY_REPO}/actions/workflows/shared-release-request.yml/dispatches",
                deploy_token,
                method="POST",
                body={"ref": "main"},
            )
            dispatched.append("shared-release-request.yml")

        if should_dispatch_native:
            # Avoid duplicate signing runs if one is already queued/in-progress for this repo
            _, existing_runs = github_api(
                f"/repos/{DEPLOY_REPO}/actions/workflows/sign-native-release.yml/runs?branch=main&per_page=5",
                deploy_token,
            )
            active = [
                r
                for r in existing_runs.get("workflow_runs", [])
                if r.get("status") in ("queued", "in_progress", "waiting")
            ]
            if not active:
                github_api(
                    f"/repos/{DEPLOY_REPO}/actions/workflows/sign-native-release.yml/dispatches",
                    deploy_token,
                    method="POST",
                    body={
                        "ref": "main",
                        "inputs": {
                            "source_commit": commit,
                            "version": version.strip(),
                            "linux_x86_run_id": str(native_runs["linux_x86_run_id"]),
                            "linux_arm64_run_id": str(
                                native_runs["linux_arm64_run_id"]
                            ),
                            "windows_x64_run_id": str(
                                native_runs["windows_x64_run_id"]
                            ),
                            "test_mode": "false",
                        },
                    },
                )
                dispatched.append("sign-native-release.yml")
    finally:
        revoke_installation_token(deploy_token)

    return {
        "status": "dispatched" if dispatched else "already_active",
        "commit": commit,
        "version": version.strip(),
        "live_version": live_version,
        "ghcr_run_id": ghcr_run_id,
        "native_runs": native_runs,
        "dispatch_app_slug": app_slug,
        "dispatch_installation_id": inst_id,
        "dispatched": dispatched,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--version-file", type=Path, default=Path("VERSION"))
    args = parser.parse_args(argv)

    app_id = os.environ.get("DEPLOY_DISPATCH_APP_ID", "").strip()
    app_pem = os.environ.get("DEPLOY_DISPATCH_APP_PRIVATE_KEY", "").strip()
    public_token = os.environ.get("GH_TOKEN", "").strip()
    if not app_id or not app_pem:
        print(
            json.dumps(
                {
                    "status": "skipped_app_not_configured",
                    "commit": args.commit,
                    "detail": "DEPLOY_DISPATCH_APP_ID / DEPLOY_DISPATCH_APP_PRIVATE_KEY not configured in ghcr-publish environment",
                },
                sort_keys=True,
            )
        )
        return 0
    if not public_token:
        raise SystemExit("BLOCKED: missing GH_TOKEN")

    version = args.version_file.read_text(encoding="utf-8").strip()
    result = evaluate_and_dispatch(
        commit=args.commit,
        version=version,
        public_token=public_token,
        app_id=app_id,
        app_private_key_pem=app_pem,
    )
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
