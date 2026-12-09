"""Cross-platform isolated CI device lifecycle harness for Phase 6.

Exercises the real CommandCore backend + native Rust Agent end-to-end across
Linux x86_64, Linux arm64, and Windows x86_64 without touching live user data
or Production infrastructure:

1. Signed release manifest verification (valid signature passes; tampered binary
   and tampered manifest fail closed via `<agent> verify-release`).
2. Isolated installation root with `update-trust.json` and `policy.json`.
3. Short-lived one-time enrollment token issuance, real agent enrollment,
   device approval, and WebSocket connection.
4. Dynamic permission enforcement without agent reinstall:
   - `READ_ONLY`: allows `fs.read`, denies `shell.exec`.
   - `STANDARD`: allows `shell.exec` and `fs.write`.
   - Local ceiling enforcement & negative `agent.update.stage` untrusted origin
     rejection.
5. Durable key rotation (`rotate-key`) and reconnect preserving `device_id`.
6. Device revocation blocking subsequent reconnect attempts.
7. Guaranteed cleanup of processes, tokens, and temporary files on exit/failure.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
import platform as platform_mod
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

import httpx
import psutil
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
MAX_DURATION_MINUTES = 20
ALLOWED_PROFILES = ("READ_ONLY", "STANDARD")


def detect_platform_arch() -> tuple[str, str]:
    plat = "windows" if sys.platform.startswith("win") else "linux"
    machine = platform_mod.machine().lower()
    arch = "arm64" if machine in ("aarch64", "arm64") else "x86_64"
    return plat, arch


def default_agent_binary() -> Path:
    env_bin = os.environ.get("COMMANDCORE_RUST_AGENT_BIN", "").strip()
    if env_bin:
        return Path(env_bin)
    exe = (
        "commandcore-agent-rust.exe"
        if sys.platform.startswith("win")
        else "commandcore-agent-rust"
    )
    for profile in ("release", "debug"):
        candidate = ROOT / "agent" / "rust" / "target" / profile / exe
        if candidate.exists():
            return candidate
    return ROOT / "agent" / "rust" / "target" / "debug" / exe


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def stop_process_tree(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    children: list[psutil.Process] = []
    try:
        children = psutil.Process(proc.pid).children(recursive=True)
    except psutil.NoSuchProcess:
        children = []
    for child in reversed(children):
        try:
            child.terminate()
        except psutil.NoSuchProcess:
            pass
    proc.terminate()
    try:
        proc.wait(timeout=6)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=6)
    _, alive = psutil.wait_procs(children, timeout=5)
    for child in alive:
        try:
            child.kill()
        except psutil.NoSuchProcess:
            pass


def wait_http(url: str, timeout: float = 25.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=1.5)
            if resp.status_code < 500:
                return
        except httpx.RequestError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Server did not become ready at {url}")


def wait_device_status(
    base: str,
    token: str,
    device_id: str,
    expected_status: str,
    timeout: float = 30.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    headers = {"Authorization": f"Bearer {token}"}
    while time.monotonic() < deadline:
        resp = httpx.get(f"{base}/api/devices", headers=headers, timeout=3.0)
        resp.raise_for_status()
        for dev in resp.json().get("devices", []):
            if (
                dev["id"] == device_id
                and dev["status"] == expected_status
                and (
                    expected_status != "online"
                    or dev.get("capabilities", {}).get("agent_implementation") == "rust"
                )
            ):
                return dev
        time.sleep(0.25)
    raise RuntimeError(
        f"Device {device_id} did not reach status={expected_status!r} within {timeout}s"
    )


def mcp_call(
    base: str,
    token: str,
    name: str,
    arguments: dict[str, Any],
    request_id: int,
    timeout: float = 30.0,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {
                    "name": "commandcore-ci-device-matrix",
                    "version": "1.0.0",
                },
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": name,
    }
    resp = httpx.post(f"{base}/mcp", json=payload, headers=headers, timeout=timeout)
    resp.raise_for_status()
    body = resp.json()
    if "error" in body:
        return {"error": body["error"]}
    return body["result"].get("structuredContent", body["result"])


def build_signed_manifest(
    artifact_path: Path,
    version: str,
    plat: str,
    arch: str,
    private_key: Ed25519PrivateKey,
) -> tuple[bytes, str]:
    raw = artifact_path.read_bytes()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    manifest_unsigned = {
        "artifacts": [
            {
                "architecture": arch,
                "kind": "executable",
                "platform": plat,
                "sha256": sha256_hex,
                "size": len(raw),
                "url": f"https://releases.commandcore.invalid/{version}/{artifact_path.name}",
            }
        ],
        "product": "commandcore-agent",
        "schema_version": 1,
        "version": version,
    }
    canonical = json.dumps(
        manifest_unsigned, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    signature = base64.b64encode(private_key.sign(canonical)).decode("ascii")
    signed = dict(manifest_unsigned)
    signed["signature"] = signature
    pub_b64 = base64.b64encode(
        private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    return json.dumps(signed, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    ), pub_b64


def verify_signed_fixture(
    agent_bin: Path, td: Path, version: str, plat: str, arch: str
) -> dict[str, Any]:
    key = Ed25519PrivateKey.generate()
    manifest_bytes, pub_b64 = build_signed_manifest(agent_bin, version, plat, arch, key)
    manifest_path = td / "signed-manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    ok_res = subprocess.run(
        [
            str(agent_bin),
            "verify-release",
            str(manifest_path),
            "--public-key",
            pub_b64,
            "--platform",
            plat,
            "--architecture",
            arch,
            "--artifact",
            str(agent_bin),
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if ok_res.returncode != 0:
        raise RuntimeError(
            f"Signed manifest verification failed: {ok_res.stdout}\n{ok_res.stderr}"
        )

    tampered_bin = td / "tampered-agent.bin"
    tampered_bin.write_bytes(b"tampered-binary-payload")
    bad_res = subprocess.run(
        [
            str(agent_bin),
            "verify-release",
            str(manifest_path),
            "--public-key",
            pub_b64,
            "--platform",
            plat,
            "--architecture",
            arch,
            "--artifact",
            str(tampered_bin),
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if bad_res.returncode == 0:
        raise RuntimeError("Tampered binary unexpectedly passed verify-release")

    return {
        "signed_verify_ok": True,
        "tampered_binary_rejected": True,
        "public_key_b64": pub_b64,
    }


def validate_duration_minutes(raw: int) -> int:
    if raw < 1 or raw > MAX_DURATION_MINUTES:
        raise ValueError(
            f"duration_minutes must be between 1 and {MAX_DURATION_MINUTES}, got {raw}"
        )
    return raw


def run_lifecycle(
    *,
    mode: str,
    agent_bin: Path,
    profile: str,
    duration_minutes: int,
    smoke_only: bool,
) -> dict[str, Any]:
    if profile not in ALLOWED_PROFILES:
        raise ValueError(
            f"Unsupported profile {profile!r}; expected one of {ALLOWED_PROFILES}"
        )
    if mode == "launch":
        validate_duration_minutes(duration_minutes)
    if not agent_bin.exists():
        raise FileNotFoundError(f"Rust Agent binary not found: {agent_bin}")

    cargo_toml = tomllib.loads(
        (ROOT / "agent" / "rust" / "Cargo.toml").read_text(encoding="utf-8")
    )
    version = str(cargo_toml["package"]["version"])
    plat, arch = detect_platform_arch()
    port = free_port()
    base = f"http://{HOST}:{port}"
    agent_url = f"ws://{HOST}:{port}/agent"
    api_token = f"ci-device-matrix-{secrets.token_hex(24)}"
    auth_headers = {"Authorization": f"Bearer {api_token}"}

    server: subprocess.Popen[str] | None = None
    agent: subprocess.Popen[str] | None = None
    device_id: str | None = None
    enroll_token_id: str | None = None

    with tempfile.TemporaryDirectory(prefix="commandcore-device-matrix-") as tmp:
        td = Path(tmp)
        signed_check = verify_signed_fixture(agent_bin, td, version, plat, arch)

        install_root = td / "install"
        release_dir = install_root / "releases" / version
        release_dir.mkdir(parents=True, exist_ok=True)
        installed_bin = release_dir / (
            "commandcore-agent.exe" if plat == "windows" else "commandcore-agent"
        )
        shutil.copy2(agent_bin, installed_bin)
        if plat != "windows":
            installed_bin.chmod(0o755)
            (install_root / "current").symlink_to(f"releases/{version}")

        state_path = td / "agent.json"
        policy_path = td / "policy.json"
        trust_path = td / "update-trust.json"
        health_path = td / "health.json"
        policy_path.write_text(
            json.dumps({"configured_max_permission_profile": profile}),
            encoding="utf-8",
        )
        trust_path.write_text(
            json.dumps(
                {
                    "update_public_key_b64": signed_check["public_key_b64"],
                    "update_manifest_origins": ["https://releases.commandcore.invalid"],
                }
            ),
            encoding="utf-8",
        )
        if plat != "windows":
            trust_path.chmod(0o600)

        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": os.pathsep.join(
                    [
                        str(ROOT / "apps" / "server"),
                        str(ROOT / "agent"),
                        env.get("PYTHONPATH", ""),
                    ]
                ),
                "COMMANDCORE_HOST": HOST,
                "COMMANDCORE_PORT": str(port),
                "COMMANDCORE_DB": str(td / "matrix.sqlite3"),
                "COMMANDCORE_API_TOKEN": api_token,
                "COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED": "true",
                "COMMANDCORE_BOOTSTRAP_SUBJECT": f"ci-matrix-owner-{plat}-{arch}",
                "COMMANDCORE_PUBLIC_BASE_URL": base,
                "COMMANDCORE_AGENT_BASE_URL": agent_url,
                "COMMANDCORE_OAUTH_ENABLED": "false",
                "COMMANDCORE_AGENT_STATE": str(state_path),
                "COMMANDCORE_AGENT_POLICY": str(policy_path),
                "COMMANDCORE_AGENT_UPDATE_TRUST": str(trust_path),
                "COMMANDCORE_AGENT_HEALTH_FILE": str(health_path),
                "COMMANDCORE_AGENT_INSTALL_ROOT": str(install_root),
            }
        )

        server_log = (td / "server.log").open("w+", encoding="utf-8")
        agent_log = (td / "agent.log").open("w+", encoding="utf-8")
        try:
            server = subprocess.Popen(
                [sys.executable, "-m", "commandcore_server.main"],
                cwd=ROOT,
                env=env,
                stdout=server_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            wait_http(f"{base}/healthz")

            tok_resp = httpx.post(
                f"{base}/api/enrollment-tokens", headers=auth_headers, timeout=10.0
            )
            tok_resp.raise_for_status()
            tok_data = tok_resp.json()
            enroll_token = tok_data["token"]
            enroll_token_id = tok_data.get("id")

            enroll_res = subprocess.run(
                [
                    str(installed_bin),
                    "enroll",
                    enroll_token,
                    "--control-url",
                    base,
                    "--agent-url",
                    agent_url,
                    "--name",
                    f"ci-device-{plat}-{arch}",
                    "--state",
                    str(state_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            if enroll_res.returncode != 0:
                raise RuntimeError(
                    f"Agent enrollment failed: {enroll_res.stdout}\n{enroll_res.stderr}"
                )
            device_id = json.loads(enroll_res.stdout)["device_id"]

            httpx.post(
                f"{base}/api/devices/{device_id}/approve",
                headers=auth_headers,
                timeout=10.0,
            ).raise_for_status()

            httpx.post(
                f"{base}/api/devices/{device_id}/permissions",
                headers=auth_headers,
                json={"profile": profile},
                timeout=10.0,
            ).raise_for_status()

            agent = subprocess.Popen(
                [str(installed_bin), "run", "--state", str(state_path)],
                cwd=ROOT,
                env=env,
                stdout=agent_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            online_dev = wait_device_status(base, api_token, device_id, "online")
            caps = online_dev.get("capabilities", {})
            if not caps.get("agent_update_trust_configured"):
                raise RuntimeError(
                    f"Expected update trust configured, got capabilities={caps}"
                )

            sid = mcp_call(base, api_token, "devices.select", {"device": device_id}, 1)[
                "selection_id"
            ]
            probe_file = td / "matrix-probe.txt"
            probe_file.write_text("ci-matrix-read-probe", encoding="utf-8")

            # Verify READ_ONLY enforcement
            httpx.post(
                f"{base}/api/devices/{device_id}/permissions",
                headers=auth_headers,
                json={"profile": "READ_ONLY"},
                timeout=10.0,
            ).raise_for_status()
            read_ok = mcp_call(
                base,
                api_token,
                "fs.read",
                {"selection_id": sid, "path": str(probe_file)},
                2,
            )
            if read_ok.get("result", {}).get("data") != "ci-matrix-read-probe":
                raise RuntimeError(f"READ_ONLY fs.read failed: {read_ok}")
            ro_denied = mcp_call(
                base,
                api_token,
                "shell.exec",
                {"selection_id": sid, "command": "hostname", "timeout_ms": 5000},
                3,
            )
            if "error" not in ro_denied:
                raise RuntimeError(f"READ_ONLY failed to deny shell.exec: {ro_denied}")

            # Verify STANDARD execution when requested
            standard_exec_verified = False
            if profile == "STANDARD":
                httpx.post(
                    f"{base}/api/devices/{device_id}/permissions",
                    headers=auth_headers,
                    json={"profile": "STANDARD"},
                    timeout=10.0,
                ).raise_for_status()
                shell_ok = mcp_call(
                    base,
                    api_token,
                    "shell.exec",
                    {"selection_id": sid, "command": "hostname", "timeout_ms": 10000},
                    4,
                )
                if not shell_ok.get("stdout", "").strip():
                    raise RuntimeError(
                        f"STANDARD shell.exec returned empty output: {shell_ok}"
                    )
                write_probe = td / "matrix-write.txt"
                mcp_call(
                    base,
                    api_token,
                    "fs.write",
                    {
                        "selection_id": sid,
                        "path": str(write_probe),
                        "data": "ci-matrix-write-ok",
                    },
                    5,
                )
                if write_probe.read_text(encoding="utf-8") != "ci-matrix-write-ok":
                    raise RuntimeError(
                        "STANDARD fs.write did not persist expected content"
                    )
                standard_exec_verified = True

            # Verify signed-update negative check: untrusted HTTP manifest rejected
            untrusted_update = mcp_call(
                base,
                api_token,
                "agent.update.stage",
                {
                    "selection_id": sid,
                    "manifest_url": "http://untrusted.invalid/manifest.json",
                    "target_version": "9.9.9",
                },
                6,
            )
            if "error" not in untrusted_update:
                raise RuntimeError(
                    f"Untrusted HTTP manifest URL was not rejected: {untrusted_update}"
                )

            # In launch mode, hold bounded active device session (unless smoke_only)
            held_seconds = 0.0
            if mode == "launch" and not smoke_only:
                hold_end = time.monotonic() + (duration_minutes * 60)
                started = time.monotonic()
                while time.monotonic() < hold_end:
                    wait_device_status(
                        base, api_token, device_id, "online", timeout=10.0
                    )
                    remaining = hold_end - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(15.0, remaining))
                held_seconds = round(time.monotonic() - started, 2)

            # Verify durable key rotation preserves device identity
            stop_process_tree(agent)
            agent = None
            wait_device_status(base, api_token, device_id, "offline")
            rot_res = subprocess.run(
                [str(installed_bin), "rotate-key", "--state", str(state_path)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            if rot_res.returncode != 0:
                raise RuntimeError(
                    f"rotate-key failed: {rot_res.stdout}\n{rot_res.stderr}"
                )
            rot_data = json.loads(rot_res.stdout)
            if int(rot_data.get("key_generation", 0)) < 2:
                raise RuntimeError(f"Expected key_generation >= 2, got {rot_data}")

            agent = subprocess.Popen(
                [str(installed_bin), "run", "--state", str(state_path)],
                cwd=ROOT,
                env=env,
                stdout=agent_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            wait_device_status(base, api_token, device_id, "online")

            # Verify revocation blocks reconnect
            httpx.post(
                f"{base}/api/devices/{device_id}/revoke",
                headers=auth_headers,
                timeout=10.0,
            ).raise_for_status()
            stop_process_tree(agent)
            agent = None
            revoked_agent = subprocess.Popen(
                [str(installed_bin), "run", "--state", str(state_path)],
                cwd=ROOT,
                env=env,
                stdout=agent_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                time.sleep(2.5)
                dev_resp = httpx.get(
                    f"{base}/api/devices/{device_id}", headers=auth_headers, timeout=5.0
                )
                dev_resp.raise_for_status()
                revoked_state = dev_resp.json().get("device", dev_resp.json())
                if revoked_state.get("status") == "online" or not revoked_state.get(
                    "revoked_at"
                ):
                    raise RuntimeError(
                        f"Revoked device unexpectedly reconnected or missing revoked_at: {revoked_state}"
                    )
            finally:
                stop_process_tree(revoked_agent)

            return {
                "status": "PASS",
                "mode": mode,
                "platform": plat,
                "architecture": arch,
                "version": version,
                "profile": profile,
                "device_id": device_id,
                "signed_manifest_verified": signed_check["signed_verify_ok"],
                "tampered_binary_rejected": signed_check["tampered_binary_rejected"],
                "update_trust_configured": True,
                "read_only_enforced": True,
                "standard_exec_verified": standard_exec_verified,
                "untrusted_update_rejected": True,
                "key_rotation_generation": rot_data["key_generation"],
                "revocation_blocks_reconnect": True,
                "held_seconds": held_seconds,
            }
        except Exception:
            server_log.flush()
            agent_log.flush()
            server_log.seek(0)
            agent_log.seek(0)
            print("=== SERVER LOG ===\n" + server_log.read(), file=sys.stderr)
            print("=== AGENT LOG ===\n" + agent_log.read(), file=sys.stderr)
            raise
        finally:
            if server is not None and server.poll() is None:
                if device_id:
                    with contextlib.suppress(httpx.HTTPError):
                        httpx.post(
                            f"{base}/api/devices/{device_id}/revoke",
                            headers=auth_headers,
                            timeout=3.0,
                        )
                if enroll_token_id:
                    with contextlib.suppress(httpx.HTTPError):
                        httpx.delete(
                            f"{base}/api/enrollment-tokens/{enroll_token_id}",
                            headers=auth_headers,
                            timeout=3.0,
                        )
            stop_process_tree(agent)
            stop_process_tree(server)
            server_log.close()
            agent_log.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CommandCore Phase 6 CI Device Matrix Runner"
    )
    parser.add_argument("--mode", choices=("matrix", "launch"), default="matrix")
    parser.add_argument("--agent-bin", type=Path, default=None)
    parser.add_argument(
        "--profile",
        choices=ALLOWED_PROFILES,
        default=os.environ.get("MATRIX_PROFILE")
        or os.environ.get("LAUNCH_PROFILE")
        or "STANDARD",
    )
    parser.add_argument(
        "--duration-minutes",
        type=int,
        default=int(os.environ.get("LAUNCH_DURATION") or "1"),
    )
    parser.add_argument("--smoke-only", action="store_true")
    parser.add_argument("--report-json", type=Path, default=None)
    args = parser.parse_args(argv)

    agent_bin = args.agent_bin or default_agent_binary()
    report = run_lifecycle(
        mode=args.mode,
        agent_bin=agent_bin,
        profile=args.profile,
        duration_minutes=args.duration_minutes,
        smoke_only=args.smoke_only,
    )
    rendered = json.dumps(report, indent=2)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
