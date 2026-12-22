"""Regression tests for MCP UI resource hygiene, theme/sizing sync, and browser retirement."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from commandcore_server import mcp
from commandcore_server.models import Principal
from starlette.requests import Request

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_request(method: str, params: dict | None = None) -> Request:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    ).encode("utf-8")

    async def receive():
        return {"type": "http.request", "body": payload}

    return Request(
        {"type": "http", "method": "POST", "path": "/mcp", "headers": []}, receive
    )


@pytest.mark.asyncio
async def test_all_registered_ui_resources_resolve_and_resources_list_stays_compact(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("COMMANDCORE_UI_TASK_DB", str(tmp_path / "ui-tasks.sqlite3"))
    handler = mcp.MCPHandler(
        SimpleNamespace(), SimpleNamespace(inc=lambda _: None), "test"
    )
    principal = Principal("owner")

    # resources/list advertises only active URIs (keeps mobile/host discovery compact)
    list_resp = await handler.handle(_make_request("resources/list"), principal)
    assert list_resp.status_code == 200
    listed = json.loads(list_resp.body)["result"]["resources"]
    listed_uris = {r["uri"] for r in listed}
    active_uris = {spec[0] for spec in handler.ui_specs.values()}
    assert listed_uris == active_uris
    assert len(listed_uris) <= 6

    # Every URI in ui_resources (including all legacy compatibility URIs) must read cleanly
    for uri in handler.ui_resources:
        read_resp = await handler.handle(
            _make_request("resources/read", {"uri": uri}), principal
        )
        assert read_resp.status_code == 200, uri
        body = json.loads(read_resp.body)
        assert "error" not in body, f"{uri}: {body}"
        html = body["result"]["contents"][0]["text"]
        assert "<!doctype html>" in html.lower(), uri


def test_task_ui_build_matches_uri_and_has_no_retired_browser_frame():
    assert mcp.TASK_UI_BUILD == "0.12.0+b26"
    assert mcp.TASK_UI_URI.endswith("-b26.html")
    assert mcp.WORKSPACE_UI_URI.endswith("-b3.html")
    assert mcp.SHELL_UI_URI.endswith("-v31-20261222.html")
    assert mcp.RECEIPT_UI_URI.endswith("-v7-20261222.html")
    assert "browserFrame" not in mcp.TASK_RUNTIME
    assert "browser.frame" not in mcp.TASK_RUNTIME
    assert "include_details:true" in mcp.TASK_RUNTIME
    assert "cmdPreview!=='[hidden]'" in mcp.TASK_RUNTIME


def test_widgets_have_host_theme_resize_and_no_bloat():
    widget = (REPO_ROOT / "apps/web/commandcore-widget.html").read_text(
        encoding="utf-8"
    )
    assert "cc-browser-state-v8" not in widget
    assert "data:image/png;base64," not in widget
    assert "ask ChatGPT" not in widget
    assert "ask your assistant" in widget
    assert 'title.textContent="";' not in widget
    assert 'title.textContent="CommandCore";' in widget
    assert '<svg class="cc-logo" viewBox="0 0 256 256"' in widget
    assert "host-context-changed" in widget
    assert "ui/notifications/size-changed" in widget
    assert len(widget) < 85_000

    octopus_svg = (REPO_ROOT / "apps/web/commandcore-octopus.svg").read_text(
        encoding="utf-8"
    )
    assert "prefers-color-scheme:dark" in octopus_svg
    assert (REPO_ROOT / "apps/web/commandcore-mark-light.png").is_file()
    assert (REPO_ROOT / "apps/web/commandcore-mark-dark.png").is_file()

    timeline = (REPO_ROOT / "apps/web/live-execution-v02.html").read_text(
        encoding="utf-8"
    )
    assert "ResizeObserver" in timeline
    assert "ui/notifications/size-changed" in timeline
    assert "commandcore.viewer" in timeline
    assert "#shell{border:0;border-radius:0;" in timeline

    receipt = (REPO_ROOT / "apps/web/operation-receipt.html").read_text(
        encoding="utf-8"
    )
    assert "v.toolOutput" in receipt
    assert "auth.whoami" in receipt
    assert "prefers-color-scheme:dark" in receipt
    assert 'viewBox="0 0 256 256"' in receipt

    shell = (REPO_ROOT / "apps/web/shell-compact-v27.html").read_text(encoding="utf-8")
    assert 'id="copy-btn"' in shell
    assert "overflow-wrap:anywhere" in shell


@pytest.mark.asyncio
async def test_stateless_oauth_client_watch_workspace_shell_card_and_isolation(
    monkeypatch, tmp_path
):
    from commandcore_server.auth import READ_SCOPE, STANDARD_SCOPE
    from commandcore_server.execution_timeline import LiveExecutionTimeline
    from commandcore_server.live_activity import LiveActivity
    from commandcore_server.tools import ToolError, ToolService, operation_ui_context

    monkeypatch.setenv("COMMANDCORE_UI_TASK_DB", str(tmp_path / "stateless.sqlite3"))
    live = LiveActivity()
    timeline = LiveExecutionTimeline(
        live.session_tag, resolve_session_tag=live.resolve_session_tag
    )
    devices = [{"id": "dev-1", "display_name": "fixture-node", "revoked_at": None}]

    class FakeDB:
        def recent_audit(self, subject, limit=100):
            return []

        def list_accessible_devices(self, subject):
            return devices

    class FakeTools:
        def __init__(self):
            self.live_activity = live
            self.timeline = timeline
            self.db = FakeDB()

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
                return await ToolService.call(
                    self, principal, name, args, host_session=host_session
                )
            if name == "shell.exec":
                key = self.live_activity.begin(
                    principal, name, args, host_session=host_session
                )
                self.live_activity.set_device(key, "dev-1")
                self.timeline.begin(principal, host_session, key, name, args)
                self.timeline.device(key, "dev-1", device_name="fixture-node")
                self.timeline.output(key, "stdout", "hello\n")
                operation_ui_context.get()["operation_id"] = key
                self.live_activity.finish(key, status="ok", exit_code=0)
                self.timeline.finish(key, status="ok", exit_code=0, duration_ms=42)
                return {
                    "execution_id": "exec-1",
                    "status": "ok",
                    "exit_code": 0,
                    "stdout": "hello\n",
                    "stderr": "",
                    "summary": "shell.exec on fixture-node: ok",
                }
            raise ToolError("unknown_tool")

    claude_a = Principal(
        subject="owner-A",
        issuer="https://auth.example",
        client_id="claude-mobile",
        auth_kind="oauth2",
        scopes=(READ_SCOPE, STANDARD_SCOPE),
    )
    claude_b = Principal(
        subject="owner-B",
        issuer="https://auth.example",
        client_id="claude-mobile",
        auth_kind="oauth2",
        scopes=(READ_SCOPE, STANDARD_SCOPE),
    )
    cursor_a = Principal(
        subject="owner-A",
        issuer="https://auth.example",
        client_id="cursor-desktop",
        auth_kind="oauth2",
        scopes=(READ_SCOPE, STANDARD_SCOPE),
    )
    handler = mcp.MCPHandler(FakeTools(), SimpleNamespace(inc=lambda _: None), "test")

    # 1. Stateless watch & workspace succeed without host_session
    watch = await handler._call_tools(claude_a, "commandcore.watch", {}, None)
    assert watch["session_available"] is True
    assert watch["session_scope"] == "client"
    assert watch["task_available"] is True
    task_id = watch["task_id"]
    ref = watch["session_ref"]

    workspace = await handler._call_tools(claude_a, "commandcore.workspace", {}, None)
    assert workspace["session_available"] is True
    assert workspace["session_ref"]

    # 2. Stateless shell.exec populates shell_card.device and duration_ms
    shell_res = await handler._call_tools(
        claude_a, "shell.exec", {"command": "export HOME=/tmp && echo hello"}, None
    )
    assert shell_res["shell_card"]["device"] == "fixture-node"
    assert isinstance(shell_res["shell_card"]["duration_ms"], int)

    # 3. Stateless activity.feed reads the task events with real timeline command & stdout
    feed = await handler._call_tools(
        claude_a,
        "activity.feed",
        {
            "task_id": task_id,
            "session_ref": ref,
            "view": "conversation",
            "include_details": True,
        },
        None,
    )
    assert feed["task"]["total"] == 1
    assert len(feed["events"]) == 1
    assert feed["events"][0]["device"] == "fixture-node"
    assert feed["events"][0]["timeline"]["command"] == "export HOME=/tmp && echo hello"
    assert feed["events"][0]["timeline"]["stdout"] == "hello\n"

    # 4. Strict isolation: another owner, another client, or a sessioned chat are rejected
    with pytest.raises(ToolError) as exc_other_owner:
        await handler._call_tools(
            claude_b,
            "activity.feed",
            {"task_id": task_id, "session_ref": ref, "view": "conversation"},
            None,
        )
    assert exc_other_owner.value.code == "invalid_session_view"

    with pytest.raises(ToolError) as exc_other_client:
        await handler._call_tools(
            cursor_a,
            "activity.feed",
            {"task_id": task_id, "session_ref": ref, "view": "conversation"},
            None,
        )
    assert exc_other_client.value.code == "invalid_session_view"

    with pytest.raises(ToolError) as exc_sessioned:
        await handler._call_tools(
            claude_a,
            "activity.feed",
            {"task_id": task_id, "session_ref": ref, "view": "conversation"},
            "explicit-chat-session",
        )
    assert exc_sessioned.value.code == "invalid_task_view"

    finished = await handler._call_tools(
        claude_a, "commandcore.finish", {"task_id": task_id}, None
    )
    assert finished["state"] == "task_closed"
    assert finished["task"]["ended"] is not None


def test_branding_icons_use_routed_mcp_icon():
    from commandcore_server.web_assets import web_asset

    main_src = (REPO_ROOT / "apps/server/commandcore_server/main.py").read_text(
        encoding="utf-8"
    )
    assert '"/mcp/commandcore-mcp-icon.png?v="' in main_src
    assert '@app.get("/mcp/commandcore-mcp-icon.png")' in main_src
    assert '"theme": "light"' in main_src
    assert '"theme": "dark"' in main_src
    # Full-bleed dark tile PNG so light and dark MCP hosts never show a white box
    raw = web_asset("commandcore-mcp-icon.png").read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"
    # PNG IHDR color_type byte (offset 25) is 2 (RGB, opaque) rather than 6 (RGBA)
    assert raw[25] == 2
