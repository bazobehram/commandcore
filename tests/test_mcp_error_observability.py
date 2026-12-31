"""Regression cases for malformed UI resource input and error telemetry."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from commandcore_server.mcp import MODERN_PROTOCOL, MCPHandler
from commandcore_server.metrics import Metrics
from commandcore_server.models import Principal
from commandcore_server.tools import ToolError
from starlette.requests import Request


def request_for(method, params, *, streaming=False, modern=False):
    headers = [(b"accept", b"application/json, text/event-stream")] if streaming else []
    params = dict(params)
    if modern:
        headers.extend(
            [
                (b"mcp-protocol-version", MODERN_PROTOCOL.encode()),
                (b"mcp-method", method.encode()),
            ]
        )
        if method == "tools/call":
            headers.append((b"mcp-name", params["name"].encode()))
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    if streaming:
        params.setdefault("_meta", {})["progressToken"] = "fixture"

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": params,
                }
            ).encode(),
            "more_body": False,
        }

    return Request(
        {"type": "http", "method": "POST", "path": "/mcp/core", "headers": headers},
        receive,
    )


def metric(metrics, name):
    return int(
        next(
            line.split()[1]
            for line in metrics.render(0).splitlines()
            if line.startswith(name + " ")
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("uri", [[], {}, 12, None, True])
@pytest.mark.parametrize("modern", [False, True])
async def test_malformed_resource_uri_returns_invalid_params_and_counts_error(
    uri, modern
):
    metrics = Metrics()
    handler = MCPHandler(SimpleNamespace(), metrics, "fixture")
    result = await handler.handle(
        request_for("resources/read", {"uri": uri}, modern=modern), Principal("owner")
    )
    assert result.status_code == 400
    assert json.loads(result.body)["error"]["code"] == -32602
    assert metric(metrics, "commandcore_mcp_errors_total") == 1


@pytest.mark.asyncio
async def test_unknown_resource_and_tool_are_counted():
    metrics = Metrics()
    handler = MCPHandler(SimpleNamespace(), metrics, "fixture")
    response = await handler.handle(
        request_for("resources/read", {"uri": "ui://unknown"}), Principal("owner")
    )
    assert json.loads(response.body)["error"]["code"] == -32002
    response = await handler.handle(
        request_for("tools/call", {"name": "unavailable.fixture"}), Principal("owner")
    )
    assert json.loads(response.body)["result"]["isError"] is True
    assert metric(metrics, "commandcore_mcp_errors_total") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True])
async def test_tool_error_telemetry_and_response_metadata_match_across_transports(
    modern,
):
    class Tools:
        async def call(self, principal, name, args):
            raise ToolError("device_offline", "fixture offline")

    metrics = Metrics()
    handler = MCPHandler(Tools(), metrics, "fixture")
    params = {"name": "system.info", "arguments": {}}
    principal = Principal("owner")
    plain = await handler.handle(
        request_for("tools/call", params, modern=modern), principal
    )
    stream = await handler.handle(
        request_for("tools/call", params, modern=modern, streaming=True), principal
    )
    chunks = [chunk async for chunk in stream.body_iterator]
    streamed = json.loads(chunks[-1].split("data: ", 1)[1])
    assert json.loads(plain.body) == streamed
    assert streamed["result"]["isError"] is True
    assert metric(metrics, "commandcore_mcp_requests_total") == 2
    assert metric(metrics, "commandcore_mcp_errors_total") == 2


@pytest.mark.asyncio
async def test_resources_unavailable_are_counted_without_enabling_resources():
    metrics = Metrics()
    handler = MCPHandler(SimpleNamespace(), metrics, "fixture")
    # Simulate a surface without any advertised UI resources.
    handler.ui_resources.clear()
    for method, params in (
        ("resources/list", {}),
        ("resources/read", {"uri": "ui://unknown"}),
    ):
        response = await handler.handle(request_for(method, params), Principal("owner"))
        assert json.loads(response.body)["error"]["code"] == -32601
    assert metric(metrics, "commandcore_mcp_errors_total") == 2
