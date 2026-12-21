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
    assert mcp.TASK_UI_BUILD == "0.12.0+b24"
    assert mcp.TASK_UI_URI.endswith("-b24.html")
    assert "browserFrame" not in mcp.TASK_RUNTIME
    assert "browser.frame" not in mcp.TASK_RUNTIME
    assert "include_details:true" in mcp.TASK_RUNTIME


def test_widgets_have_host_theme_resize_and_no_bloat():
    widget = (REPO_ROOT / "apps/web/commandcore-widget.html").read_text(
        encoding="utf-8"
    )
    assert "cc-browser-state-v8" not in widget
    assert "data:image/png;base64," not in widget
    assert "host-context-changed" in widget
    assert "ui/notifications/size-changed" in widget
    assert len(widget) < 85_000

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

    shell = (REPO_ROOT / "apps/web/shell-compact-v27.html").read_text(encoding="utf-8")
    assert 'id="copy-btn"' in shell
