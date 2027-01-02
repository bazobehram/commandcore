"""Exercise an unsigned candidate on a disposable macOS hosted runner.

No production server, no root, no TCC changes, unique user LaunchAgent only.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def wait_for(fn, timeout=40):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            value = fn()
            if value:
                return value
        except (
            httpx.HTTPError,
            subprocess.SubprocessError,
            ValueError,
            KeyError,
            AttributeError,
        ):
            pass
        time.sleep(0.4)
    raise RuntimeError("LaunchAgent acceptance observation timed out")


def command(*args, env=None, check=True):
    return subprocess.run(
        list(map(str, args)),
        env=env,
        check=check,
        capture_output=True,
        text=True,
        timeout=25,
    ).stdout


def main() -> int:
    # Import the existing loopback harness without relying on pytest paths.
    sys.path.insert(0, str(ROOT / "tests"))
    from device_matrix_runner import (
        HOST,
        free_port,
        mcp_call,
        stop_process_tree,
        wait_device_status,
        wait_http,
    )

    binary, output = map(Path, sys.argv[1:])
    binary = binary.resolve()
    version = (ROOT / "VERSION").read_text().strip()
    report = {
        "status": "FAIL",
        "source_commit": os.environ["GITHUB_SHA"],
        "candidate_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "version": version,
        "architecture": platform.machine(),
        "os_version": platform.mac_ver()[0],
        "checks": {},
        "limits": [
            "unsigned locally built candidate, no notarization or signed feed",
            "loopback server and fixture approval; no live IdP or production enrollment",
            "user STANDARD ceiling, no TCC or privileged helper, no actual OS reboot",
        ],
    }
    try:
        assert os.getenv("GITHUB_ACTIONS") == "true"
        assert sys.platform == "darwin" and os.getuid() != 0
        assert report["os_version"].split(".")[0] == os.environ["LAB_OS"]
        assert report["architecture"] == os.environ["LAB_ARCH"]
        assert command(binary, "--version").strip().endswith(version)
        with tempfile.TemporaryDirectory(prefix="cc-macos-lab-") as tmp:
            td = Path(tmp)
            app = td / "app"
            state = app / "device.json"
            plist = td / "agent.plist"
            label = "app.commandcore.agent.lab-" + secrets.token_hex(8)
            domain = f"gui/{os.getuid()}"
            endpoint = f"{domain}/{label}"
            port = free_port()
            base = f"http://{HOST}:{port}"
            token = secrets.token_urlsafe(40)
            headers = {"Authorization": "Bearer " + token, "Origin": base}
            env = {
                **os.environ,
                "COMMANDCORE_LOG_DIR": str(td / "logs"),
                "COMMANDCORE_HOST": HOST,
                "COMMANDCORE_PORT": str(port),
                "COMMANDCORE_API_TOKEN": token,
                "COMMANDCORE_DB": str(td / "db.sqlite3"),
                "COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED": "true",
                "COMMANDCORE_BOOTSTRAP_SUBJECT": "macos-lab-owner",
                "COMMANDCORE_PUBLIC_BASE_URL": base,
                "COMMANDCORE_AGENT_BASE_URL": f"ws://{HOST}:{port}/agent",
                "COMMANDCORE_OAUTH_ENABLED": "false",
            }
            args = ["--app-dir", str(app), "--plist", str(plist), "--label", label]
            installed = app / "bin/commandcore-agent"
            server = enrolling = None
            did = None
            try:
                with (
                    (td / "server.log").open("w") as log,
                    (td / "enroll.log").open("w+") as elog,
                ):
                    server = subprocess.Popen(
                        [sys.executable, "-m", "commandcore_server.main"],
                        cwd=ROOT,
                        env=env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                    )
                    wait_http(base + "/healthz")
                    command(
                        "bash",
                        ROOT / "install/macos.sh",
                        "--binary",
                        binary,
                        "--server",
                        base,
                        "--no-start",
                        *args,
                        env=env,
                    )
                    assert (
                        hashlib.sha256(installed.read_bytes()).hexdigest()
                        == report["candidate_sha256"]
                    )
                    assert not state.exists()
                    command("plutil", "-lint", plist)
                    report["checks"]["native_install_and_plist"] = True

                    def enroll(client):
                        nonlocal enrolling
                        elog.seek(0)
                        elog.truncate()
                        enrolling = subprocess.Popen(
                            [
                                str(installed),
                                "enroll",
                                base,
                                "--insecure",
                                "--no-connect",
                                "--state",
                                str(state),
                            ],
                            cwd=ROOT,
                            env=env,
                            stdout=elog,
                            stderr=subprocess.STDOUT,
                        )
                        transcript = wait_for(
                            lambda: (
                                text
                                if "Waiting for approval"
                                in (text := (td / "enroll.log").read_text())
                                else None
                            )
                        )
                        view = re.search(r"/enroll/#([\w-]+)", transcript).group(1)
                        code = re.search(
                            r"Verification code:\s*([A-Z2-9]{4}-[A-Z2-9]{4})",
                            transcript,
                        ).group(1)
                        client.post(
                            "/api/enrollment/review", json={"view_token": view}
                        ).raise_for_status()
                        client.post(
                            "/api/enrollment/decision",
                            json={
                                "view_token": view,
                                "code": code,
                                "approve": True,
                                "grant_to_me": True,
                            },
                        ).raise_for_status()
                        assert enrolling.wait(25) == 0
                        enrolling = None
                        device_id = json.loads(state.read_text())["device_id"]
                        assert state.stat().st_mode & 0o077 == 0
                        return device_id

                    with httpx.Client(
                        base_url=base, headers=headers, timeout=10
                    ) as client:
                        did = enroll(client)
                        report["checks"]["one_time_code_approval"] = True
                        command("launchctl", "bootstrap", domain, plist)
                        observed = wait_device_status(base, token, did, "online")
                        assert observed["permission_profile"] == "STANDARD"
                        selection = mcp_call(
                            base, token, "devices.select", {"device": did}, 1
                        )["selection_id"]
                        probe = td / "probe.txt"

                        def shell():
                            result = mcp_call(
                                base,
                                token,
                                "shell.exec",
                                {
                                    "selection_id": selection,
                                    "command": "printf macos-lab",
                                },
                                2,
                            )
                            return result.get("stdout", "").strip() == "macos-lab"

                        assert shell()
                        mcp_call(
                            base,
                            token,
                            "fs.write",
                            {
                                "selection_id": selection,
                                "path": str(probe),
                                "data": "macos-lab",
                            },
                            3,
                        )
                        assert probe.read_text() == "macos-lab"
                        client.post(
                            f"/api/devices/{did}/permissions",
                            json={"profile": "READ_ONLY"},
                        ).raise_for_status()
                        assert "error" in mcp_call(
                            base,
                            token,
                            "shell.exec",
                            {"selection_id": selection, "command": "printf blocked"},
                            4,
                        )
                        assert (
                            mcp_call(
                                base,
                                token,
                                "fs.read",
                                {"selection_id": selection, "path": str(probe)},
                                5,
                            )["result"]["data"]
                            == "macos-lab"
                        )
                        blocked = td / "blocked.txt"
                        assert "error" in mcp_call(
                            base,
                            token,
                            "fs.write",
                            {
                                "selection_id": selection,
                                "path": str(blocked),
                                "data": "denied",
                            },
                            9,
                        )
                        assert not blocked.exists()
                        denied = client.post(
                            f"/api/devices/{did}/permissions",
                            json={"profile": "FULL_CONTROL"},
                        )
                        assert denied.status_code == 409
                        client.post(
                            f"/api/devices/{did}/permissions",
                            json={"profile": "STANDARD"},
                        ).raise_for_status()
                        assert shell()
                        report["checks"][
                            "standard_read_only_and_full_control_denial"
                        ] = True

                        def pid():
                            return int(
                                re.search(
                                    r"(?m)^\s*pid = (\d+)",
                                    command("launchctl", "print", endpoint),
                                ).group(1)
                            )

                        old = pid()
                        command("launchctl", "kickstart", "-k", endpoint)
                        wait_for(lambda: (new := pid()) > 0 and new != old)
                        wait_for(shell)
                        report["checks"][
                            "launchagent_restart_and_real_mcp_reconnect"
                        ] = True
                        client.post(f"/api/devices/{did}/revoke").raise_for_status()
                        old_id = did
                        wait_for(
                            lambda: (
                                not any(
                                    d["id"] == old_id
                                    for d in client.get("/api/devices").json()[
                                        "devices"
                                    ]
                                )
                            )
                        )
                        assert "error" in mcp_call(
                            base,
                            token,
                            "shell.exec",
                            {"selection_id": selection, "command": "printf revoked"},
                            6,
                        )
                        assert (
                            json.loads(
                                command(
                                    installed,
                                    "check-identity",
                                    "--state",
                                    state,
                                    env=env,
                                )
                            )["status"]
                            == "revoked"
                        )
                        report["checks"]["revoked"] = True
                    command(
                        "bash",
                        ROOT / "install/uninstall-macos.sh",
                        "--complete",
                        *args,
                        env=env,
                    )
                    assert (
                        not app.exists()
                        and not plist.exists()
                        and not (td / "logs").exists()
                    )
                    probe_service = subprocess.run(
                        ["launchctl", "print", endpoint],
                        capture_output=True,
                        check=False,
                    )
                    assert probe_service.returncode != 0
                    report["checks"]["complete_scoped_user_uninstall"] = True
                    command(
                        "bash",
                        ROOT / "install/macos.sh",
                        "--binary",
                        binary,
                        "--server",
                        base,
                        "--no-start",
                        *args,
                        env=env,
                    )
                    assert (
                        hashlib.sha256(installed.read_bytes()).hexdigest()
                        == report["candidate_sha256"]
                    )
                    assert not state.exists()
                    command("plutil", "-lint", plist)
                    with httpx.Client(
                        base_url=base, headers=headers, timeout=10
                    ) as client:
                        did = enroll(client)
                        assert did != old_id
                        command("launchctl", "bootstrap", domain, plist)
                        observed = wait_device_status(base, token, did, "online")
                        assert observed["permission_profile"] == "STANDARD"
                        selection = mcp_call(
                            base, token, "devices.select", {"device": did}, 7
                        )["selection_id"]
                        assert shell()
                        assert not any(
                            d["id"] == old_id
                            for d in mcp_call(base, token, "devices.list", {}, 8)[
                                "devices"
                            ]
                        )
                        report["checks"]["clean_reinstall_and_new_identity"] = True
                        client.post(f"/api/devices/{did}/revoke").raise_for_status()
                    command(
                        "bash",
                        ROOT / "install/uninstall-macos.sh",
                        "--complete",
                        *args,
                        env=env,
                    )
                    # Record only safe booleans and the service query exit code.
                    # Keep the original strict acceptance conditions, while
                    # distinguishing leftover files from a registered service.
                    cleanup = {
                        "app_absent": not app.exists(),
                        "plist_absent": not plist.exists(),
                        "logs_absent": not (td / "logs").exists(),
                        "service_query_exit": subprocess.run(
                            ["launchctl", "print", endpoint],
                            capture_output=True,
                            check=False,
                        ).returncode,
                    }
                    report["reinstall_cleanup_observation"] = cleanup
                    assert (
                        cleanup["app_absent"]
                        and cleanup["plist_absent"]
                        and cleanup["logs_absent"]
                    )
                    assert cleanup["service_query_exit"] != 0
                    report["checks"]["reinstalled_identity_cleanup"] = True
            finally:
                if did and server and server.poll() is None:
                    try:
                        httpx.post(
                            base + f"/api/devices/{did}/revoke",
                            headers=headers,
                            timeout=3,
                        )
                    except httpx.HTTPError:
                        pass
                command(
                    "bash",
                    ROOT / "install/uninstall-macos.sh",
                    "--complete",
                    *args,
                    env=env,
                    check=False,
                )
                stop_process_tree(enrolling)
                stop_process_tree(server)
        report["status"] = "PASS"
    except (
        AssertionError,
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        AttributeError,
        subprocess.SubprocessError,
        httpx.HTTPError,
    ) as exc:
        # No fixture credentials or enrollment transcript in artifacts.
        report["reason"] = type(exc).__name__ + ": acceptance step failed"
        print(report["reason"], file=sys.stderr)
    finally:
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
