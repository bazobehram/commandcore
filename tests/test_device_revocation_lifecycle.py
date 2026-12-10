"""Regression tests for device revocation, single-instance lock, complete uninstall, and re-enrollment."""

from __future__ import annotations

import asyncio
import base64
import importlib
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import uvicorn
from commandcore_server.agent_gateway import AgentManager
from commandcore_server.db import Database
from commandcore_server.metrics import Metrics
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]


def _load_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("COMMANDCORE_DB", str(tmp_path / "lifecycle.sqlite3"))
    monkeypatch.setenv(
        "COMMANDCORE_API_TOKEN", "lifecycle-bootstrap-token-0123456789abcdef"
    )
    monkeypatch.setenv(
        "COMMANDCORE_SESSION_SECRET", "lifecycle-session-secret-0123456789abcdef"
    )
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED", "true")
    monkeypatch.setenv("COMMANDCORE_BOOTSTRAP_SUBJECT", "owner-lifecycle")
    monkeypatch.setenv("COMMANDCORE_PUBLIC_BASE_URL", "http://127.0.0.1")
    monkeypatch.setenv("COMMANDCORE_OAUTH_ENABLED", "false")
    monkeypatch.setenv("COMMANDCORE_PRIVATE_OWNER_SUBJECT", "")

    import commandcore_server.config as cfg_mod

    importlib.reload(cfg_mod)
    import commandcore_server.main as main_mod

    return importlib.reload(main_mod)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_identity_status_endpoint_distinguishes_revoked_and_hides_unauthenticated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_mod = _load_server(tmp_path, monkeypatch)
    tok = main_mod.db.create_enrollment_token("owner-lifecycle", 300)["token"]
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")

    with TestClient(main_mod.app) as client:
        # Missing / bad auth never leaks anything
        assert client.get("/api/agent/identity-status").status_code == 401
        assert (
            client.get(
                "/api/agent/identity-status",
                headers={"Authorization": "Device unknown:wrong"},
            ).status_code
            == 401
        )

        enrolled = client.post(
            "/api/agent/enroll",
            json={
                "token": tok,
                "display_name": "win-lifecycle",
                "hostname": "win-lifecycle",
                "platform": "Windows",
                "architecture": "x86_64",
                "agent_version": "0.9.3",
                "protocol_version": "1",
                "public_key_b64": pub_b64,
                "capabilities": {},
            },
        )
        assert enrolled.status_code == 201
        did = enrolled.json()["device_id"]
        dev_token = enrolled.json()["device_token"]

        # Wrong token for existing device must still return 401
        assert (
            client.get(
                "/api/agent/identity-status",
                headers={"Authorization": f"Device {did}:wrong-token"},
            ).status_code
            == 401
        )

        # Pending device
        r_pending = client.get(
            "/api/agent/identity-status",
            headers={"Authorization": f"Device {did}:{dev_token}"},
        )
        assert r_pending.status_code == 200
        assert r_pending.json() == {"status": "pending", "device_id": did}

        # Approved active device
        main_mod.db.approve_device("owner-lifecycle", did)
        r_active = client.get(
            "/api/agent/identity-status",
            headers={"Authorization": f"Device {did}:{dev_token}"},
        )
        assert r_active.status_code == 200
        assert r_active.json() == {"status": "active", "device_id": did}

        # Revoked device with genuine revoked credential -> authoritative revoked
        assert main_mod.db.revoke_device("owner-lifecycle", did)
        r_revoked = client.get(
            "/api/agent/identity-status",
            headers={"Authorization": f"Device {did}:{dev_token}"},
        )
        assert r_revoked.status_code == 200
        assert r_revoked.json() == {"status": "revoked", "device_id": did}

        # Wrong token for revoked device must STILL return 401 (no revocation oracle)
        assert (
            client.get(
                "/api/agent/identity-status",
                headers={"Authorization": f"Device {did}:wrong-token"},
            ).status_code
            == 401
        )


@pytest.mark.asyncio
async def test_disconnect_device_revoked_sends_revoked_frame_and_4403(
    tmp_path: Path,
) -> None:
    db = Database(str(tmp_path / "disc.sqlite3"))
    manager = AgentManager(db, Metrics(), 1024)
    sent: list[dict] = []
    closed: list[tuple[int, str | None]] = []

    class FakeWs:
        async def send_json(self, payload: dict) -> None:
            sent.append(payload)

        async def close(self, code: int = 1000, reason: str | None = None) -> None:
            closed.append((code, reason))

    manager.connections["dev-1"] = SimpleNamespace(
        websocket=FakeWs(), send_lock=asyncio.Lock()
    )
    await manager.disconnect_device("dev-1", revoked=True)
    assert sent == [
        {"type": "revoked", "reason": "device_revoked", "device_id": "dev-1"}
    ]
    assert closed == [(4403, "device_revoked")]


def test_live_rust_agent_stops_on_revocation_and_blocks_duplicate_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_path = ROOT / "agent/rust/target/debug/commandcore-agent-rust"
    if not bin_path.is_file():
        bin_path = ROOT / "agent/rust/target/release/commandcore-agent-rust"
    if not bin_path.is_file():
        pytest.skip("compiled Rust agent binary not present in this test job")

    main_mod = _load_server(tmp_path, monkeypatch)
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    ws_url = f"ws://127.0.0.1:{port}/agent"

    config = uvicorn.Config(
        main_mod.app, host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    state_dir = tmp_path / "agent-state"
    state_dir.mkdir(mode=0o700)
    state_path = state_dir / "agent.json"
    health_path = state_dir / "health.json"
    env = {
        **os.environ,
        "COMMANDCORE_AGENT_STATE": str(state_path),
        "COMMANDCORE_AGENT_HEALTH_FILE": str(health_path),
    }

    proc1 = None
    try:
        # Wait for uvicorn readiness
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)

        tok = main_mod.db.create_enrollment_token("owner-lifecycle", 300)["token"]
        enroll = subprocess.run(
            [
                str(bin_path),
                "enroll",
                tok,
                "--control-url",
                base_url,
                "--agent-url",
                ws_url,
                "--state",
                str(state_path),
                "--insecure",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert enroll.returncode == 0, enroll.stderr
        device_id = json.loads(state_path.read_text())["device_id"]
        main_mod.db.approve_device("owner-lifecycle", device_id)

        # Start live agent #1
        proc1 = subprocess.Popen(
            [str(bin_path), "run", "--state", str(state_path)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if health_path.is_file():
                h = json.loads(health_path.read_text())
                if h.get("connected") is True and h.get("device_id") == device_id:
                    break
            time.sleep(0.2)
        assert json.loads(health_path.read_text()).get("connected") is True

        # Launching a duplicate agent against the SAME state file must exit cleanly
        # without replacing connection #1!
        dup = subprocess.run(
            [str(bin_path), "run", "--state", str(state_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert dup.returncode == 0
        assert "already running" in dup.stderr.lower()
        assert proc1.poll() is None

        # Check-identity reports active without disconnecting proc1
        chk_active = subprocess.run(
            [str(bin_path), "check-identity", "--state", str(state_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert chk_active.returncode == 0
        assert json.loads(chk_active.stdout)["status"] == "active"

        # Permanently revoke the device -> proc1 MUST stop retrying and exit 0 on its own!
        with TestClient(main_mod.app) as client:
            rev = client.post(
                f"/api/devices/{device_id}/revoke",
                headers={
                    "Authorization": "Bearer lifecycle-bootstrap-token-0123456789abcdef"
                },
            )
            assert rev.status_code == 200
        rc = proc1.wait(timeout=15)
        assert rc == 0
        h_rev = json.loads(health_path.read_text())
        assert h_rev.get("connected") is False
        assert h_rev.get("revoked") is True
        assert h_rev.get("detail") == "device_revoked"

        # Check-identity now authoritatively reports revoked
        chk_rev = subprocess.run(
            [str(bin_path), "check-identity", "--state", str(state_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert chk_rev.returncode == 0
        assert json.loads(chk_rev.stdout)["status"] == "revoked"

        # Re-launching agent on the permanently revoked state must immediately stop (exit 0)
        relaunch = subprocess.run(
            [str(bin_path), "run", "--state", str(state_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert relaunch.returncode == 0
        assert "permanently revoked" in relaunch.stderr.lower()
    finally:
        if proc1 and proc1.poll() is None:
            proc1.terminate()
            proc1.wait(timeout=5)
        server.should_exit = True
        thread.join(timeout=5)


def test_windows_and_linux_complete_uninstall_and_reenroll_contracts() -> None:
    win_inst = (ROOT / "install/windows.ps1").read_text(encoding="utf-8")
    win_uninst = (ROOT / "install/uninstall-windows.ps1").read_text(encoding="utf-8")
    lin_inst = (ROOT / "install/linux.sh").read_text(encoding="utf-8")
    lin_uninst = (ROOT / "install/uninstall-linux.sh").read_text(encoding="utf-8")
    ws_html = (ROOT / "apps/workspace-angular/src/app/app.html").read_text(
        encoding="utf-8"
    )
    ws_ts = (ROOT / "apps/workspace-angular/src/app/app.ts").read_text(encoding="utf-8")

    assert len(win_inst.encode("utf-8")) < 65536
    for token in (
        "[switch]$Reenroll",
        "Stop-ManagedAgentProcesses",
        "Test-LocalHealthRevoked",
        "check-identity",
    ):
        assert token in win_inst

    for token in (
        "[switch]$Complete",
        "[switch]$RemoveIdentity",
        "[switch]$RemovePrivilegedHelper",
        "Stop-ManagedAgentProcesses",
        "Stop-AndDeleteHelperService",
        "-Verb RunAs",
    ):
        assert token in win_uninst

    for token in ("--reenroll", "check-identity", "belongs to another server"):
        assert token in lin_inst

    for token in ("--complete", "--remove-identity", "--remove-helper"):
        assert token in lin_uninst

    assert 'data-testid="revoked-lifecycle-guide"' in ws_html
    assert 'data-testid="device-lifecycle-actions"' in ws_html
    assert "windowsUninstallCmd()" in ws_html
    assert "windowsReenrollCmd()" in ws_html
    assert "-Complete" in ws_ts
    assert "-Reenroll" in ws_ts
