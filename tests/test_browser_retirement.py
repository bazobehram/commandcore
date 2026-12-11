"""Verify complete Standalone Browser retirement while preserving shared device/desktop/activity features."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from commandcore_server.config import Settings
from commandcore_server.mcp import MCPHandler
from commandcore_server.metrics import Metrics
from commandcore_server.tools import (
    CORE_TOOL_NAMES,
    DEVICE_TOOLS,
    TOOL_DEFINITIONS,
    ToolService,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_no_standalone_browser_modules_assets_or_scripts_remain() -> None:
    server_dir = REPO_ROOT / "apps/server/commandcore_server"
    assert list(server_dir.glob("browser_*.py")) == []
    assert list((REPO_ROOT / "apps/web").glob("browser-*")) == []
    assert list((REPO_ROOT / "scripts").glob("browser_*.py")) == []


def test_no_standalone_browser_settings_remain() -> None:
    field_names = {f.name for f in dataclasses.fields(Settings)}
    assert not any("browser" in name.lower() for name in field_names)


def test_no_standalone_browser_mcp_tools_or_ui_resources_remain() -> None:
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert not any(n.startswith("browser.") for n in names)
    assert not any(n.startswith("browser.") for n in CORE_TOOL_NAMES)

    # Shared native desktop, activity, timeline, and receipt tools remain intact
    for required in (
        "devices.list",
        "devices.select",
        "shell.exec",
        "desktop.windows",
        "screen.capture",
        "keyboard.type",
        "mouse.click",
        "clipboard.read",
        "activity.feed",
        "activity.watch",
        "commandcore.watch",
        "execution.timeline",
        "execution.timeline.watch",
    ):
        assert required in names, f"shared tool missing: {required}"
    assert "desktop.windows" in DEVICE_TOOLS
    assert "screen.capture" in DEVICE_TOOLS

    class _DummyDB:
        pass

    class _DummyAgents:
        pass

    svc = ToolService(_DummyDB(), _DummyAgents(), 600)
    handler = MCPHandler(svc, Metrics(), "test")
    handler_names = {t["name"] for t in handler.definitions}
    assert not any(n.startswith("browser.") for n in handler_names)
    assert not any("browser" in uri.lower() for uri in handler.ui_resources)


def test_workspace_angular_has_no_standalone_browser_view() -> None:
    app_ts = (REPO_ROOT / "apps/workspace-angular/src/app/app.ts").read_text()
    app_html = (REPO_ROOT / "apps/workspace-angular/src/app/app.html").read_text()
    assert "/api/browser/" not in app_ts
    assert "loadBrowserSessions" not in app_ts
    assert "view()==='browser'" not in app_html


def test_healthz_disables_caching(monkeypatch, tmp_path):
    import importlib
    import sys

    monkeypatch.setenv("COMMANDCORE_API_TOKEN", "a" * 40)
    monkeypatch.setenv("COMMANDCORE_PANEL_SESSION_SECRET", "b" * 40)
    monkeypatch.setenv("COMMANDCORE_DB_PATH", str(tmp_path / "healthz.sqlite3"))
    sys.modules.pop("commandcore_server.main", None)
    sys.modules.pop("commandcore_server.config", None)
    main = importlib.import_module("commandcore_server.main")
    from starlette.testclient import TestClient

    with TestClient(main.app) as client:
        resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.headers.get("cache-control") == "no-store"
    assert resp.json()["status"] == "ok"
