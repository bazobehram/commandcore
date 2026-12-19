#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def wait_http(url: str, timeout=20.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            r = httpx.get(url, timeout=1)
            if r.status_code < 500:
                return
            last = f"status {r.status_code}"
        except Exception as exc:
            last = exc
        time.sleep(0.2)
    raise RuntimeError(f"server not ready: {last}")


def wait_online(base: str, token: str, device_id: str, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = httpx.get(
            base + "/api/devices",
            headers={"Authorization": f"Bearer {token}"},
            timeout=2,
        )
        r.raise_for_status()
        for d in r.json()["devices"]:
            if d["id"] == device_id and d["status"] == "online":
                return d
        time.sleep(0.25)
    raise RuntimeError("agent did not become online")


def meta():
    return {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {
            "name": "commandcore-smoke",
            "version": "0.8.0",
        },
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def mcp(base: str, token: str, method: str, params: dict, request_id: int):
    body = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": {**params, "_meta": meta()},
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": method,
    }
    if method == "tools/call":
        headers["Mcp-Name"] = str(params["name"])
    r = httpx.post(base + "/mcp", json=body, headers=headers, timeout=40)
    r.raise_for_status()
    data = r.json()
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def verify_legacy_roundtrips(base: str, token: str, device_id: str, probe: Path):
    """Exercise each initialize-era wire format against a real enrolled Agent."""
    protocols = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
    verified = []
    for protocol in protocols:
        with httpx.Client(
            base_url=base,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": protocol,
            },
            timeout=20,
        ) as client:
            request_id = 0

            def rpc(method, params=None):
                nonlocal request_id
                body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
                if method.startswith("notifications/"):
                    response = client.post("/mcp", json=body)
                    assert response.status_code == 202
                    return None
                request_id += 1
                body["id"] = request_id
                response = client.post("/mcp", json=body)
                response.raise_for_status()
                envelope = response.json()
                assert envelope["jsonrpc"] == "2.0" and envelope["id"] == request_id
                return envelope["result"]

            def call(name, arguments):
                result = rpc("tools/call", {"name": name, "arguments": arguments})
                assert result["isError"] is False, (protocol, name, result)
                assert result["content"][0]["type"] == "text"
                plain = json.loads(result["content"][0]["text"])
                assert plain == result["structuredContent"]
                return plain

            initialized = rpc(
                "initialize",
                {
                    "protocolVersion": protocol,
                    "capabilities": {},
                    "clientInfo": {"name": "generic-smoke", "version": "1"},
                },
            )
            assert initialized["protocolVersion"] == protocol
            rpc("notifications/initialized")
            assert {"devices.list", "devices.select", "system.info", "fs.read"} <= {
                tool["name"] for tool in rpc("tools/list")["tools"]
            }
            assert device_id in {d["id"] for d in call("devices.list", {})["devices"]}
            sid = call("devices.select", {"device": device_id})["selection_id"]
            info = call("system.info", {"selection_id": sid})
            assert info["result"]["hostname"] == socket.gethostname()
            read = call("fs.read", {"selection_id": sid, "path": str(probe)})
            assert read["result"]["data"] == "generic MCP fixture"
        verified.append(protocol)
    return verified


def stop_process(p: subprocess.Popen):
    if p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=5)


def verify_streaming(base: str, token: str, selection_id: str):
    """A real HTTP SSE request crosses the Agent transport, without UI mounts."""
    request_id = 800
    body = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": "system.metrics",
            "arguments": {"selection_id": selection_id},
            "_meta": {**meta(), "progressToken": "stream-fixture"},
        },
    }
    messages = []
    with httpx.stream(
        "POST",
        base + "/mcp",
        json=body,
        timeout=40,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
            "Mcp-Method": "tools/call",
            "Mcp-Name": "system.metrics",
        },
    ) as response:
        response.raise_for_status()
        assert response.headers["content-type"].startswith("text/event-stream")
        for line in response.iter_lines():
            if line.startswith("data: "):
                messages.append(json.loads(line[6:]))
    progress = [m for m in messages if m.get("method") == "notifications/progress"]
    assert [m["params"]["progress"] for m in progress] == [0, 1], messages
    assert all(m["params"]["progressToken"] == "stream-fixture" for m in progress)
    assert messages[-1]["id"] == request_id
    result = messages[-1]["result"]
    assert result["isError"] is False
    assert (
        result.get("_meta", {}).get("ui", {}).get("resourceUri")
        == "ui://commandcore/operation-receipt-v6-20261219.html"
    )
    receipt = result["structuredContent"]["_ui_receipt"]
    assert receipt["tool"] == "system.metrics"
    assert receipt["status"] in {"ok", "returned", "completed"}


def main() -> int:
    port = free_port()
    base = f"http://{HOST}:{port}"
    agent_url = f"ws://{HOST}:{port}/agent"
    token = "integration-test-bootstrap-token-0123456789abcdef"
    with tempfile.TemporaryDirectory(prefix="commandcore-smoke-") as td:
        td = Path(td)
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": os.pathsep.join(
                    [
                        str(ROOT / "apps/server"),
                        str(ROOT / "agent"),
                        env.get("PYTHONPATH", ""),
                    ]
                ),
                "COMMANDCORE_HOST": HOST,
                "COMMANDCORE_PORT": str(port),
                "COMMANDCORE_DB": str(td / "commandcore.sqlite3"),
                "COMMANDCORE_API_TOKEN": token,
                "COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED": "true",
                "COMMANDCORE_BOOTSTRAP_SUBJECT": "smoke-owner",
                "COMMANDCORE_PUBLIC_BASE_URL": base,
                "COMMANDCORE_AGENT_BASE_URL": agent_url,
                "COMMANDCORE_AGENT_STATE": str(td / "agent.json"),
            }
        )
        server_log = (td / "server.log").open("w+")
        agent_log = (td / "agent.log").open("w+")
        server = subprocess.Popen(
            [sys.executable, "-m", "commandcore_server.main"],
            cwd=ROOT,
            env=env,
            stdout=server_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        agent = None
        try:
            wait_http(base + "/healthz")
            auth = {"Authorization": f"Bearer {token}"}
            e = httpx.post(base + "/api/enrollment-tokens", headers=auth, timeout=5)
            e.raise_for_status()
            enroll_token = e.json()["token"]

            enroll = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "commandcore_agent.cli",
                    "enroll",
                    enroll_token,
                    "--control-url",
                    base,
                    "--agent-url",
                    agent_url,
                    "--name",
                    "smoke-device",
                    "--state",
                    str(td / "agent.json"),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            if enroll.returncode != 0:
                raise RuntimeError("enroll failed: " + enroll.stdout + enroll.stderr)
            enroll_json = json.loads(enroll.stdout.split("Device is pending", 1)[0])
            device_id = enroll_json["device_id"]

            a = httpx.post(
                base + f"/api/devices/{device_id}/approve", headers=auth, timeout=5
            )
            a.raise_for_status()
            agent = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "commandcore_agent.cli",
                    "run",
                    "--state",
                    str(td / "agent.json"),
                ],
                cwd=ROOT,
                env=env,
                stdout=agent_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            device = wait_online(base, token, device_id)
            health_path = td / "health.json"
            for _ in range(50):
                if health_path.exists():
                    break
                time.sleep(0.05)
            health = json.loads(health_path.read_text())
            assert (
                health["connected"] is True
                and health["version"] == (ROOT / "VERSION").read_text().strip()
            ), health

            discover = mcp(base, token, "server/discover", {}, 1)
            assert "2026-07-28" in discover["supportedVersions"]

            tools = mcp(base, token, "tools/list", {}, 2)
            names = {x["name"] for x in tools["tools"]}
            assert {
                "devices.list",
                "devices.select",
                "shell.exec",
                "process.list",
                "fs.read",
                "git.status",
                "git.run",
                "docker.ps",
            }.issubset(names)

            listed = mcp(
                base, token, "tools/call", {"name": "devices.list", "arguments": {}}, 3
            )
            listed_payload = listed["structuredContent"]
            assert any(d["id"] == device_id for d in listed_payload["devices"])

            selected = mcp(
                base,
                token,
                "tools/call",
                {"name": "devices.select", "arguments": {"device": device_id}},
                4,
            )
            selection_id = selected["structuredContent"]["selection_id"]
            verify_streaming(base, token, selection_id)
            probe = td / "generic-mcp-probe.txt"
            probe.write_text("generic MCP fixture", encoding="utf-8")
            legacy_protocols = verify_legacy_roundtrips(base, token, device_id, probe)

            executed = mcp(
                base,
                token,
                "tools/call",
                {
                    "name": "shell.exec",
                    "arguments": {
                        "selection_id": selection_id,
                        "command": "hostname",
                        "timeout_ms": 5000,
                    },
                },
                5,
            )
            payload = executed["structuredContent"]
            expected = socket.gethostname()
            got = payload["stdout"].strip()
            assert payload["exit_code"] == 0, payload
            assert got == expected, (got, expected, payload)

            git_status_ok = None
            git_run_ok = None
            import shutil

            if shutil.which("git"):
                repo = td / "git-smoke"
                repo.mkdir()
                subprocess.run(
                    ["git", "-C", str(repo), "init"],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(repo),
                        "config",
                        "user.email",
                        "smoke@example.test",
                    ],
                    check=True,
                )
                subprocess.run(
                    ["git", "-C", str(repo), "config", "user.name", "Smoke"], check=True
                )
                (repo / "proof.txt").write_text("commandcore-v0.7\n")
                subprocess.run(["git", "-C", str(repo), "add", "proof.txt"], check=True)
                subprocess.run(
                    ["git", "-C", str(repo), "commit", "-m", "smoke"],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                gstatus = mcp(
                    base,
                    token,
                    "tools/call",
                    {
                        "name": "git.status",
                        "arguments": {"selection_id": selection_id, "repo": str(repo)},
                    },
                    6,
                )["structuredContent"]
                assert gstatus["result"]["clean"] is True, gstatus
                git_status_ok = True
                grun = mcp(
                    base,
                    token,
                    "tools/call",
                    {
                        "name": "git.run",
                        "arguments": {
                            "selection_id": selection_id,
                            "repo": str(repo),
                            "args": ["rev-parse", "--is-inside-work-tree"],
                        },
                    },
                    7,
                )["structuredContent"]
                assert grun["stdout"].strip() == "true", grun
                git_run_ok = True

            print(
                json.dumps(
                    {
                        "status": "PASS",
                        "protocol": "2026-07-28",
                        "legacy_protocol_roundtrips": legacy_protocols,
                        "device_id": device_id,
                        "device_status": device["status"],
                        "selection_id": selection_id,
                        "command": "hostname",
                        "expected_hostname": expected,
                        "returned_hostname": got,
                        "git_status": git_status_ok,
                        "git_run": git_run_ok,
                        "fresh_connected_health": health["connected"],
                        "agent_version": health["version"],
                        "round_trip": "MCP -> CommandCore -> Agent -> shell/git -> Agent -> CommandCore -> MCP",
                    },
                    indent=2,
                )
            )
            return 0
        except Exception:
            server_log.flush()
            agent_log.flush()
            server_log.seek(0)
            agent_log.seek(0)
            print("--- server log ---", file=sys.stderr)
            print(server_log.read(), file=sys.stderr)
            print("--- agent log ---", file=sys.stderr)
            print(agent_log.read(), file=sys.stderr)
            raise
        finally:
            if agent is not None:
                stop_process(agent)
            stop_process(server)
            server_log.close()
            agent_log.close()


if __name__ == "__main__":
    raise SystemExit(main())
