"""Tests for client-neutral MCP sessions, model-independent tracking, and redacted timeline."""

from __future__ import annotations

import json
import uuid

import pytest
from commandcore_server import mcp as m
from commandcore_server.auth import READ_SCOPE, STANDARD_SCOPE
from commandcore_server.execution_timeline import LiveExecutionTimeline
from commandcore_server.live_activity import LiveActivity
from commandcore_server.metrics import Metrics
from commandcore_server.models import Principal
from commandcore_server.tools import ToolError, operation_ui_context
from starlette.requests import Request


def _http_request(
    method: str,
    params: dict,
    *,
    headers: dict[str, str] | None = None,
    path: str = "/mcp",
) -> Request:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request(
        {"type": "http", "method": "POST", "path": path, "headers": raw_headers},
        receive,
    )


class _FakeDB:
    def __init__(self, devices=None):
        self._devices = devices or [
            {"id": "dev-1", "display_name": "fixture-node", "revoked_at": None}
        ]

    def recent_audit(self, subject, limit=100):
        return []

    def list_accessible_devices(self, subject):
        return list(self._devices)


class _HarnessTools:
    def __init__(self):
        self.live_activity = LiveActivity()
        self.timeline = LiveExecutionTimeline(self.live_activity.session_tag)
        self.db = _FakeDB()

    def _require_scope(self, principal, name):
        pass

    async def call(self, principal, name, args, host_session=None):
        if name in {"commandcore.watch", "activity.watch"}:
            return {
                "state": "dashboard_ready",
                **self.live_activity.issue_viewer(principal, host_session),
                "mode": "read_only",
            }
        if name == "activity.feed":
            ref = args.get("session_ref")
            tag = (
                self.live_activity.resolve_viewer(principal, ref)
                if isinstance(ref, str)
                else self.live_activity.session_tag(host_session)
            )
            if tag is None:
                raise ToolError("invalid_session_view")
            return self.live_activity.snapshot(
                principal,
                [],
                self.db.list_accessible_devices(principal.subject),
                args.get("limit", 25),
                include_details=bool(args.get("include_details", False)),
                session_tag=tag,
            )
        if name == "execution.timeline":
            return self.timeline.read(
                principal,
                host_session,
                self.db.list_accessible_devices(principal.subject),
                after_seq=args.get("after_seq", 0),
                limit=args.get("limit", 50),
            )
        op_id = self.live_activity.begin(
            principal, name, args, host_session=host_session
        )
        self.live_activity.set_device(op_id, "dev-1")
        self.timeline.begin(principal, host_session, op_id, name, args)
        self.timeline.device(op_id, "dev-1", device_name="fixture-node")
        sink = operation_ui_context.get()
        if isinstance(sink, dict):
            sink["operation_id"] = op_id
        managed_pid = None
        stats = None
        if name == "shell.exec":
            stdout = args.get("_mock_stdout", "3 passed in 0.4s\n")
            stderr = args.get("_mock_stderr", "")
            if stdout:
                self.timeline.output(op_id, "stdout", stdout)
            if stderr:
                self.timeline.output(op_id, "stderr", stderr)
            result = {
                "execution_id": str(uuid.uuid4()),
                "status": "ok",
                "exit_code": 0,
                "stdout": stdout,
                "stderr": stderr,
                "summary": "shell.exec on fixture-node: ok",
            }
        elif name == "fs.write":
            stats = {"bytes_written": 256}
            result = {
                "execution_id": str(uuid.uuid4()),
                "status": "ok",
                "result": {"bytes_written": 256},
                "summary": "fs.write on fixture-node: ok",
            }
        elif name == "process.start":
            managed_pid = str(uuid.uuid4())
            result = {
                "execution_id": str(uuid.uuid4()),
                "status": "started",
                "result": {"process_id": managed_pid},
                "summary": "process.start on fixture-node: started",
            }
        elif name == "process.stop":
            self.timeline.mark_process_stopped(
                principal, host_session, args.get("process_id")
            )
            result = {
                "execution_id": str(uuid.uuid4()),
                "status": "ok",
                "summary": "process.stop on fixture-node: ok",
            }
        else:
            result = {
                "execution_id": str(uuid.uuid4()),
                "status": "ok",
                "result": {"ok": True},
                "summary": f"{name} on fixture-node: ok",
            }
        self.live_activity.finish(
            op_id,
            status=result["status"],
            execution_id=result["execution_id"],
            exit_code=result.get("exit_code"),
            managed_process_id=managed_pid,
        )
        self.timeline.finish(
            op_id,
            status=result["status"],
            exit_code=result.get("exit_code"),
            duration_ms=42,
            stats=stats,
        )
        if managed_pid:
            self.timeline.attach_process(op_id, managed_pid)
        return result


def _principal(subject="owner-a", client_id="claude-client"):
    return Principal(
        subject=subject,
        issuer="https://identity.example",
        client_id=client_id,
        auth_kind="oauth2",
        scopes=(READ_SCOPE, STANDARD_SCOPE),
    )


@pytest.mark.asyncio
async def test_initialize_issues_mcp_session_id_and_tracks_generic_clients(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("COMMANDCORE_UI_TASK_DB", str(tmp_path / "tasks.sqlite3"))
    tools = _HarnessTools()
    handler = m.MCPHandler(tools, Metrics(), "0.9.7")
    principal = _principal(client_id="cursor-mcp")
    other = _principal(subject="owner-b", client_id="cursor-mcp")

    init_resp = await handler.handle(
        _http_request("initialize", {"protocolVersion": "2025-11-25"}),
        principal,
    )
    session_id = init_resp.headers.get("mcp-session-id")
    assert session_id and len(session_id) >= 32
    init_body = json.loads(init_resp.body)["result"]
    assert "tracks operations automatically" in init_body["instructions"]

    # Generic MCP client echoes Mcp-Session-Id without openai/session metadata.
    for tool_name, arguments in (
        ("fs.read", {"path": "/srv/app/login.py"}),
        ("shell.exec", {"command": "pytest -q"}),
        ("fs.write", {"path": "/srv/app/login.py"}),
    ):
        resp = await handler.handle(
            _http_request(
                "tools/call",
                {"name": tool_name, "arguments": arguments},
                headers={"Mcp-Session-Id": session_id},
            ),
            principal,
        )
        res = json.loads(resp.body)["result"]
        assert res["isError"] is False
        # Unwatched calls keep their standalone UI metadata (shell / fs.write).
        if tool_name == "shell.exec":
            assert res["_meta"]["ui"]["resourceUri"] == m.SHELL_UI_URI
        elif tool_name == "fs.write":
            assert res["_meta"]["ui"]["resourceUri"] == m.RECEIPT_UI_URI

    # Opening commandcore.watch late adopts all 3 prior automatically tracked operations.
    watch_resp = await handler.handle(
        _http_request(
            "tools/call",
            {"name": "commandcore.watch", "arguments": {}},
            headers={"Mcp-Session-Id": session_id},
        ),
        principal,
    )
    watch = json.loads(watch_resp.body)["result"]["structuredContent"]
    assert watch["task_available"] is True
    assert watch["adopted"] is True
    assert watch["task"]["total"] == 3
    assert watch["task"]["device"] == "fixture-node"
    assert len(watch["events"]) == 3
    task_id = watch["task_id"]
    session_ref = watch["session_ref"]

    # Subsequent calls inside the watched task suppress duplicate per-step cards.
    tracked_resp = await handler.handle(
        _http_request(
            "tools/call",
            {"name": "shell.exec", "arguments": {"command": "git status"}},
            headers={"Mcp-Session-Id": session_id},
        ),
        principal,
    )
    tracked = json.loads(tracked_resp.body)["result"]
    assert "openai/outputTemplate" not in tracked.get("_meta", {})

    # Another user reusing the same Mcp-Session-Id cannot access the first user's task.
    foreign_resp = await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "activity.feed",
                "arguments": {
                    "view": "conversation",
                    "task_id": task_id,
                    "session_ref": session_ref,
                },
            },
            headers={"Mcp-Session-Id": session_id},
        ),
        other,
    )
    assert json.loads(foreign_resp.body)["result"]["isError"] is True

    # Starting a second watch freezes the first watched task and begins a new one.
    second_resp = await handler.handle(
        _http_request(
            "tools/call",
            {"name": "commandcore.watch", "arguments": {}},
            headers={"Mcp-Session-Id": session_id},
        ),
        principal,
    )
    second = json.loads(second_resp.body)["result"]["structuredContent"]
    assert second["adopted"] is False
    assert second["task_id"] != task_id
    assert second["task"]["total"] == 0


@pytest.mark.asyncio
async def test_timeline_redaction_and_process_stop_enrichment(monkeypatch, tmp_path):
    monkeypatch.setenv("COMMANDCORE_UI_TASK_DB", str(tmp_path / "tasks.sqlite3"))
    tools = _HarnessTools()
    handler = m.MCPHandler(tools, Metrics(), "0.9.7")
    principal = _principal()
    session_meta = {"io.modelcontextprotocol/sessionId": "codex-session-42"}

    watch_resp = await handler.handle(
        _http_request(
            "tools/call",
            {"name": "commandcore.watch", "arguments": {}, "_meta": session_meta},
        ),
        principal,
    )
    watch = json.loads(watch_resp.body)["result"]["structuredContent"]
    task_id = watch["task_id"]
    session_ref = watch["session_ref"]

    # 1) Normal developer command exposes redacted command & bounded stdout.
    await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "shell.exec",
                "arguments": {
                    "command": "pytest -q",
                    "_mock_stdout": "ok API_KEY=supersecret123 Bearer tok_abc123\n",
                },
                "_meta": session_meta,
            },
        ),
        principal,
    )
    # 2) Sensitive command strictly withholds command & stdout.
    await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "shell.exec",
                "arguments": {
                    "command": "cat .env",
                    "_mock_stdout": "DB_PASSWORD=should_never_leak\n",
                },
                "_meta": session_meta,
            },
        ),
        principal,
    )
    # 3) Managed process start attaches process_id, stop marks it stopped.
    start_resp = await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "process.start",
                "arguments": {"command": "npm test"},
                "_meta": session_meta,
            },
        ),
        principal,
    )
    proc_id = json.loads(start_resp.body)["result"]["structuredContent"]["result"][
        "process_id"
    ]

    # Detailed feed includes safe timeline previews & redacted stdout.
    feed_resp = await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "activity.feed",
                "arguments": {
                    "view": "conversation",
                    "task_id": task_id,
                    "session_ref": session_ref,
                    "include_details": True,
                },
                "_meta": session_meta,
            },
        ),
        principal,
    )
    events = json.loads(feed_resp.body)["result"]["structuredContent"]["events"]
    pytest_event = next(
        e for e in events if e.get("timeline", {}).get("command") == "pytest -q"
    )
    assert "[REDACTED]" in pytest_event["timeline"]["stdout"]
    assert "supersecret123" not in pytest_event["timeline"]["stdout"]
    assert "tok_abc123" not in pytest_event["timeline"]["stdout"]

    sensitive_events = [
        e
        for e in events
        if e["tool"] == "shell.exec"
        and e.get("timeline", {}).get("output_policy") == "hidden"
    ]
    assert len(sensitive_events) == 1
    assert "stdout" not in sensitive_events[0]["timeline"]
    assert "should_never_leak" not in json.dumps(events)

    proc_event = next(e for e in events if e["tool"] == "process.start")
    assert proc_event["timeline"]["managed_process_id"] == proc_id
    assert proc_event["timeline"]["process_stopped"] is False

    # Stop the managed process and confirm timeline reflects process_stopped=True.
    await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "process.stop",
                "arguments": {"process_id": proc_id},
                "_meta": session_meta,
            },
        ),
        principal,
    )
    after_stop = await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "activity.feed",
                "arguments": {
                    "view": "conversation",
                    "task_id": task_id,
                    "session_ref": session_ref,
                    "include_details": True,
                },
                "_meta": session_meta,
            },
        ),
        principal,
    )
    events_after = json.loads(after_stop.body)["result"]["structuredContent"]["events"]
    proc_after = next(e for e in events_after if e["tool"] == "process.start")
    assert proc_after["timeline"]["process_stopped"] is True

    # Non-detailed feed MUST NOT attach timeline stdout/commands.
    plain_resp = await handler.handle(
        _http_request(
            "tools/call",
            {
                "name": "activity.feed",
                "arguments": {
                    "view": "conversation",
                    "task_id": task_id,
                    "session_ref": session_ref,
                    "include_details": False,
                },
                "_meta": session_meta,
            },
        ),
        principal,
    )
    plain_events = json.loads(plain_resp.body)["result"]["structuredContent"]["events"]
    assert all("timeline" not in e for e in plain_events)
