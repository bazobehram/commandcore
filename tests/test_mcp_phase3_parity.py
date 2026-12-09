"""Targeted Phase 3 Private-feature parity and client-independent MCP checks."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "server"))

import pytest

from commandcore_server.auth import Principal
from commandcore_server.mcp import (
    BROWSER_WIDGET_URI,
    MCPHandler,
    RECEIPT_UI_URI,
    SHELL_UI_URI,
    TIMELINE_UI_URI,
)
from commandcore_server.tools import TOOL_DEFINITIONS


class _FakeRequest:
    def __init__(self, payload: dict, protocol_version: str = "2025-06-18") -> None:
        self._payload = payload
        self.headers = {"mcp-protocol-version": protocol_version}

    async def json(self) -> dict:
        return self._payload


def _make_handler() -> MCPHandler:
    tools = MagicMock()
    tools.live_activity = MagicMock()
    tools.live_activity.issue_viewer.return_value = {"token": "v"}
    metrics = MagicMock()
    return MCPHandler(
        tools=tools,
        metrics=metrics,
        server_version="0.9.0-rc9",
    )


def _principal() -> Principal:
    return Principal(
        subject="user-phase3",
        scopes=("commandcore:read", "commandcore:standard", "commandcore:full"),
        auth_kind="oauth2",
    )


def test_private_parity_tool_inventory_includes_all_core_and_gui_capabilities():
    names = {t["name"] for t in TOOL_DEFINITIONS}
    required = {
        "devices.list",
        "devices.select",
        "shell.exec",
        "fs.read",
        "fs.write",
        "process.list",
        "git.status",
        "services.manage",
        "desktop.windows",
        "screen.capture",
        "mouse.click",
        "keyboard.type",
        "keyboard.keypress",
        "clipboard.read",
        "clipboard.write",
        "browser.open",
        "browser.watch",
        "browser.handoff",
        "execution.timeline",
        "execution.timeline.watch",
        "agent.update.status",
        "agent.update.stage",
        "agent.update.activate",
        "agent.update.rollback",
    }
    assert required.issubset(names)
    assert len(names) >= 78


@pytest.mark.asyncio
async def test_inline_card_framing_and_display_modes_match_private_parity():
    handler = _make_handler()
    principal = _principal()

    resp = await handler.handle(
        _FakeRequest(
            {"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}}
        ),
        principal,
    )
    body = json.loads(resp.body)
    by_uri = {r["uri"]: r for r in body["result"]["resources"]}

    assert RECEIPT_UI_URI in by_uri
    assert TIMELINE_UI_URI in by_uri
    assert SHELL_UI_URI in by_uri
    assert BROWSER_WIDGET_URI in by_uri

    assert by_uri[RECEIPT_UI_URI]["_meta"]["openai/widgetHeightHint"] == 92
    assert by_uri[RECEIPT_UI_URI]["_meta"]["openai/ui"] == {
        "availableDisplayModes": ["inline"],
        "preferredDisplayMode": "inline",
    }
    assert by_uri[TIMELINE_UI_URI]["_meta"]["openai/widgetHeightHint"] == 520
    assert by_uri[TIMELINE_UI_URI]["_meta"]["openai/ui"] == {
        "availableDisplayModes": ["inline"],
        "preferredDisplayMode": "inline",
    }
    assert by_uri[SHELL_UI_URI]["_meta"]["openai/ui"] == {
        "availableDisplayModes": ["inline"],
        "preferredDisplayMode": "inline",
    }

    for uri, expected_hint in (
        (RECEIPT_UI_URI, 92),
        (TIMELINE_UI_URI, 520),
        (SHELL_UI_URI, None),
    ):
        read_resp = await handler.handle(
            _FakeRequest(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/read",
                    "params": {"uri": uri},
                }
            ),
            principal,
        )
        content = json.loads(read_resp.body)["result"]["contents"][0]
        assert content["_meta"]["openai/ui"] == {
            "availableDisplayModes": ["inline"],
            "preferredDisplayMode": "inline",
        }
        if expected_hint is not None:
            assert content["_meta"]["openai/widgetHeightHint"] == expected_hint


@pytest.mark.asyncio
async def test_client_independent_mcp_tool_call_returns_plain_content_and_structured_data():
    handler = _make_handler()
    principal = _principal()

    async def fake_execute(p, name, arguments, client_id=None, host_session=None):
        return {
            "devices": [
                {
                    "id": "dev-1",
                    "display_name": "Linux Workstation",
                    "permission_profile": "FULL_CONTROL",
                }
            ]
        }

    handler.tools.call = fake_execute
    resp = await handler.handle(
        _FakeRequest(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "devices.list", "arguments": {}},
            }
        ),
        principal,
    )
    res = json.loads(resp.body)["result"]
    assert res["isError"] is False
    assert isinstance(res["content"], list) and res["content"][0]["type"] == "text"
    assert "Linux Workstation" in res["content"][0]["text"]
    assert (
        res["structuredContent"]["devices"][0]["permission_profile"] == "FULL_CONTROL"
    )
