from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from commandcore_server.mcp import MODERN_PROTOCOL, MCPHandler, _modernize
from commandcore_server.models import Principal
from commandcore_server.tools import ToolError
from starlette.requests import Request


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["2025-11-25", "2025-06-18", MODERN_PROTOCOL])
async def test_brand_icon_discovery_preserves_older_protocols(protocol):
    icons = [
        {"src": "https://control.example/commandcore-icon.png", "mimeType": "image/png"}
    ]
    handler = MCPHandler(
        SimpleNamespace(), SimpleNamespace(inc=lambda _: None), "candidate", icons=icons
    )
    modern = protocol == MODERN_PROTOCOL
    method = "server/discover" if modern else "initialize"
    params = {"protocolVersion": protocol}
    headers = []
    if modern:
        params = {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": protocol,
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        }
        headers = [
            (b"mcp-protocol-version", protocol.encode()),
            (b"mcp-method", method.encode()),
        ]

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
            ).encode(),
        }

    response = await handler.handle(
        Request(
            {"type": "http", "method": "POST", "path": "/mcp", "headers": headers},
            receive,
        ),
        Principal("owner"),
    )
    result = json.loads(response.body)["result"]
    info = (
        result["_meta"]["io.modelcontextprotocol/serverInfo"]
        if modern
        else result["serverInfo"]
    )
    assert info["name"] == "commandcore"
    assert (
        "only for an explicitly requested aggregate task panel"
        in result["instructions"]
    )
    assert "Call shell.exec directly" in result["instructions"]
    if protocol == "2025-06-18":
        assert "icons" not in info
    else:
        assert info["icons"] == icons


@pytest.mark.asyncio
async def test_core_surface_lists_only_daily_tools_and_rejects_admin():
    from commandcore_server.tools import CORE_TOOL_DEFINITIONS, CORE_TOOL_NAMES

    handler = MCPHandler(
        SimpleNamespace(),
        SimpleNamespace(inc=lambda name: None),
        "candidate",
        definitions=CORE_TOOL_DEFINITIONS,
        name="CommandCore Core",
    )

    async def request_for(method, params):
        async def receive():
            return {
                "type": "http.request",
                "body": json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
                ).encode(),
                "more_body": False,
            }

        return Request(
            {"type": "http", "method": "POST", "path": "/mcp/core", "headers": []},
            receive,
        )

    response = await handler.handle(
        await request_for("tools/list", {}), Principal("owner")
    )
    assert {
        t["name"] for t in json.loads(response.body)["result"]["tools"]
    } == CORE_TOOL_NAMES | {
        "commandcore.viewer",
        "commandcore.finish",
        "commandcore.workspace",
    }
    assert len(CORE_TOOL_NAMES) == 48
    response = await handler.handle(
        await request_for("tools/call", {"name": "system.reboot", "arguments": {}}),
        Principal("owner"),
    )
    assert json.loads(response.body)["result"]["isError"] is True


def test_aliases_advertise_distinct_tool_titles():
    handler = MCPHandler(SimpleNamespace(), SimpleNamespace(), "candidate")
    by_name = {tool["name"]: tool for tool in handler.definitions}
    assert len(by_name) == len(handler.definitions)
    titles = [
        by_name[name]["title"]
        for name in ("commandcore.watch", "commandcore.workspace", "commandcore.viewer")
    ]
    assert len(set(titles)) == len(titles)
    for name in ("commandcore.workspace", "commandcore.viewer", "browser.search"):
        tool = by_name[name]
        assert tool["annotations"]["title"] == tool["title"]
        assert tool["_meta"]["openai/toolInvocation/invoking"] == f"{tool['title']}…"
    watch = by_name["commandcore.watch"]
    assert "Open only when explicitly requested" in watch["description"]
    assert (
        "Do not open an aggregate panel automatically"
        in by_name["shell.exec"]["description"]
    )
    assert "call shell.exec directly" in by_name["shell.exec"]["description"]
    assert (
        by_name["commandcore.workspace"]["securitySchemes"] == watch["securitySchemes"]
    )
    assert by_name["commandcore.viewer"]["_meta"]["ui"]["visibility"] == ["app"]


@pytest.mark.asyncio
async def test_browser_close_schema_preserves_stale_session_guard():
    handler = MCPHandler(
        SimpleNamespace(), SimpleNamespace(inc=lambda _: None), "candidate"
    )

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            ).encode(),
            "more_body": False,
        }

    request = Request(
        {"type": "http", "method": "POST", "path": "/mcp", "headers": []},
        receive,
    )
    principal = Principal(
        "owner", "client", "oauth2", ("commandcore:standard",), "https://idp.test"
    )
    response = await handler.handle(request, principal)
    tools = json.loads(response.body)["result"]["tools"]
    close = next(tool for tool in tools if tool["name"] == "browser.close")
    assert close["inputSchema"] == {
        "type": "object",
        "properties": {
            "session_ref": {"type": "string", "maxLength": 128},
            "expected_session_id": {"type": "string", "minLength": 1, "maxLength": 128},
        },
        "required": [],
        "additionalProperties": False,
    }
    assert {"type": "oauth2", "scopes": ["commandcore:standard"]} in close[
        "securitySchemes"
    ]


@pytest.mark.asyncio
async def test_supported_progress_uses_standard_sse_and_final_rpc_result():
    from commandcore_server.activity import notify

    class Tools:
        live_activity = SimpleNamespace(
            issue_viewer=lambda principal, session: {"fixture": True},
            session_tag=lambda session: None,
        )

        async def call(self, principal, name, args):
            await notify(
                {"tool": name, "execution_id": "execution", "status": "running"}
            )
            await notify({"tool": name, "execution_id": "execution", "status": "ok"})
            return {"status": "ok", "result": {}}

    handler = MCPHandler(Tools(), SimpleNamespace(inc=lambda name: None), "candidate")
    body = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "system.info",
            "arguments": {},
            "_meta": {"progressToken": "fixture-progress"},
        },
    }

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(body).encode(),
            "more_body": False,
        }

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "headers": [(b"accept", b"application/json, text/event-stream")],
        },
        receive,
    )
    response = await handler.handle(request, Principal("owner"))
    chunks = [chunk async for chunk in response.body_iterator]
    messages = [json.loads(chunk.split("data: ", 1)[1]) for chunk in chunks]
    assert [m["params"]["progress"] for m in messages[:2]] == [0, 1]
    assert all(m["method"] == "notifications/progress" for m in messages[:2])
    assert messages[-1]["id"] == 7
    assert messages[-1]["result"]["isError"] is False


def test_modern_cacheable_result_has_required_fields():
    x = _modernize("tools/list", {"tools": []})
    assert x["resultType"] == "complete"
    assert x["ttlMs"] == 0
    assert x["cacheScope"] == "private"


def test_modern_tool_call_result_gets_result_type_only():
    x = _modernize("tools/call", {"content": []})
    assert x["resultType"] == "complete"
    assert "ttlMs" not in x


def test_tool_definitions_have_mcp_risk_annotations():
    from commandcore_server.tools import TOOL_DEFINITIONS

    by_name = {t["name"]: t for t in TOOL_DEFINITIONS}
    for tool in TOOL_DEFINITIONS:
        assert tool["_meta"]["securitySchemes"] == tool["securitySchemes"]
        for key in ("openai/toolInvocation/invoking", "openai/toolInvocation/invoked"):
            assert 0 < len(tool["_meta"][key]) <= 64
    assert by_name["fs.read"]["annotations"]["readOnlyHint"] is True
    assert by_name["fs.delete"]["annotations"]["destructiveHint"] is True
    assert by_name["shell.exec"]["annotations"]["openWorldHint"] is True
    assert by_name["package.install"]["annotations"]["openWorldHint"] is True


def test_tool_risk_annotations_cover_overwrites_public_web_and_read_only_docker():
    from commandcore_server.tools import TOOL_DEFINITIONS

    by_name = {tool["name"]: tool["annotations"] for tool in TOOL_DEFINITIONS}
    for name in ("fs.write", "fs.patch", "fs.copy", "package.install", "browser.close"):
        assert by_name[name]["readOnlyHint"] is False
        assert by_name[name]["destructiveHint"] is True

    for name in (
        "docker.ps",
        "docker.inspect",
        "docker.logs",
        "browser.observe",
        "browser.elements",
        "browser.links",
    ):
        assert by_name[name]["readOnlyHint"] is True
        assert by_name[name]["destructiveHint"] is False

    definitions = {tool["name"]: tool for tool in TOOL_DEFINITIONS}
    standard_scope = definitions["browser.open"]["securitySchemes"]
    full_scope = [{"type": "oauth2", "scopes": ["commandcore:full"]}]
    for name in ("docker.ps", "docker.inspect", "docker.logs"):
        assert definitions[name]["securitySchemes"] == full_scope
    for name in ("browser.observe", "browser.elements", "browser.links"):
        assert definitions[name]["securitySchemes"] == standard_scope

    for name in (
        "browser.open",
        "browser.observe",
        "browser.elements",
        "browser.frame",
        "browser.move",
        "browser.click",
        "browser.type",
        "browser.keypress",
        "browser.scroll",
        "browser.links",
        "browser.follow",
        "browser.back",
        "browser.forward",
    ):
        assert by_name[name]["openWorldHint"] is True

    handler = MCPHandler(
        SimpleNamespace(), SimpleNamespace(inc=lambda _: None), "candidate"
    )
    browser_search = next(
        tool for tool in handler.definitions if tool["name"] == "browser.search"
    )
    assert browser_search["annotations"]["openWorldHint"] is True
    assert browser_search["securitySchemes"] == standard_scope


def test_modern_results_can_be_stamped_with_server_info():
    from commandcore_server.mcp import _with_server_info

    out = _with_server_info({"resultType": "complete"}, "0.3.0")
    assert out["_meta"]["io.modelcontextprotocol/serverInfo"] == {
        "name": "commandcore",
        "version": "0.3.0",
    }


@pytest.mark.asyncio
async def test_oauth_scope_failure_gives_mcp_reauthorization_challenge():
    class Tools:
        _required_scope = staticmethod(lambda name: "commandcore:standard")

        async def call(self, principal, name, args):
            raise ToolError("insufficient_scope", "scope required")

    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "shell.exec",
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    }

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(body).encode(),
            "more_body": False,
        }

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "headers": [
                (b"mcp-protocol-version", MODERN_PROTOCOL.encode()),
                (b"mcp-method", b"tools/call"),
                (b"mcp-name", b"shell.exec"),
            ],
        },
        receive,
    )
    challenge = 'Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource", scope="commandcore:standard", error="insufficient_scope", error_description="Additional authorization is required for this tool"'
    handler = MCPHandler(
        Tools(),
        SimpleNamespace(inc=lambda name: None),
        "0.9.0-rc1",
        lambda scope: challenge,
    )
    response = await handler.handle(
        request, Principal("user", "client", "oauth2", ("commandcore:read",))
    )
    result = json.loads(response.body)["result"]
    assert result["isError"] is True
    assert result["_meta"]["mcp/www_authenticate"] == [challenge]
    assert result["_meta"]["commandcore/operation"] == {
        "tool": "shell.exec",
        "kind": "activity",
        "status": "error",
    }
    assert "io.modelcontextprotocol/serverInfo" in result["_meta"]
