from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from commandcore_server.config import Settings
from commandcore_server.mcp import MODERN_PROTOCOL, MCPHandler
from commandcore_server.models import Principal
from commandcore_server.owner_job_durable import SQLiteOwnerJobProposals
from commandcore_server.owner_job_mcp import (
    APPROVAL_UI_URI,
    APPROVAL_TOOL_NAMES,
    OwnerJobMCP,
)
from commandcore_server.tools import (
    CORE_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
    ToolService,
)
from starlette.requests import Request

DEVICE = "12345678-1234-4234-8234-123456789abc"
ISSUER = "https://auth.fixture.invalid/"
AUDIENCE = "https://fixture.invalid"
REQUESTER = Principal(
    "alice", "fixture-requester", "oauth2", ("commandcore:standard",), ISSUER
)
OTHER = Principal("alice", "other-client", "oauth2", ("commandcore:standard",), ISSUER)
APPROVER = Principal("alice", "fixture-phone", "oauth2", ("commandcore:full",), ISSUER)


class FixtureTools:
    def __init__(self):
        self.device = {
            "id": DEVICE,
            "owner_id": "alice",
            "is_owner": True,
            "display_name": "Fixture device",
            "status": "online",
            "platform": "Linux",
            "permission_profile": "STANDARD",
            "access_max_permission_profile": "FULL_CONTROL",
            "capabilities": {
                "local_max_permission_profile": "FULL_CONTROL",
                "privileged_helper": True,
                "owner_job_authorization_required": True,
                "temporary_owner_job_authorization_enabled": True,
            },
        }

    def _resolve_device(self, principal, args):
        return self.device

    _non_oauth_device_profile = ToolService._non_oauth_device_profile
    _effective_device_profile = ToolService._effective_device_profile

    async def call(self, *args, **kwargs):
        raise AssertionError("MCP approval tool must not execute device commands")


@pytest.fixture
def fixture(tmp_path):
    tmp_path.chmod(0o700)
    store = SQLiteOwnerJobProposals(tmp_path / "queue.sqlite3", b"x" * 32)
    settings = Settings(
        owner_job_pilot_enabled=True,
        owner_job_temporary_pilot_enabled=True,
        owner_job_pilot_device_id=DEVICE,
        owner_job_pilot_subject="alice",
        owner_job_pilot_client_id="fixture-phone",
        owner_job_temporary_requester_client_id="fixture-requester",
        oauth_issuer=ISSUER,
        public_base_url=AUDIENCE,
    )
    tools = FixtureTools()
    return tools, OwnerJobMCP(settings, tools, store), store


async def request(handler, principal, method, params, modern=False):
    headers = []
    if modern:
        params = dict(params)
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        headers = [
            (b"mcp-protocol-version", MODERN_PROTOCOL.encode()),
            (b"mcp-method", method.encode()),
        ]
        if method == "tools/call":
            headers.append((b"mcp-name", params["name"].encode()))

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
            ).encode(),
        }

    r = await handler.handle(
        Request(
            {"type": "http", "method": "POST", "path": "/mcp", "headers": headers},
            receive,
        ),
        principal,
    )
    return json.loads(r.body)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "modern,definitions", [(False, TOOL_DEFINITIONS), (True, CORE_TOOL_DEFINITIONS)]
)
async def test_mcp_same_compact_approval_card_and_text_fallback(
    fixture, modern, definitions
):
    tools, adapter, store = fixture
    handler = MCPHandler(
        tools,
        SimpleNamespace(inc=lambda n: None),
        "candidate",
        definitions=definitions,
        owner_job_mcp=adapter,
    )
    available = await request(handler, REQUESTER, "tools/list", {}, modern)
    listed = {t["name"]: t for t in available["result"]["tools"]}
    assert APPROVAL_TOOL_NAMES <= set(listed)
    assert "owner_jobs.approve" not in listed
    assert listed["owner_jobs.request"]["_meta"]["ui"]["resourceUri"] == APPROVAL_UI_URI
    res = await request(
        handler,
        REQUESTER,
        "tools/call",
        {
            "name": "owner_jobs.request",
            "arguments": {"device_id": DEVICE, "command": "id -u", "timeout_ms": 1000},
        },
        modern,
    )
    result = res["result"]
    data = result["structuredContent"]
    assert data["status"] == "pending" and data["grants_permission"] is False
    assert (
        data["execution_confirmed"] is False
        and data["approval_requires_independent_signer"] is True
    )
    assert (
        data["review_url"]
        == AUDIENCE + "/owner-approval?execution_id=" + data["execution_id"]
    )
    assert data["command_preview"]["command"] == "id -u"
    assert "no administrator action has run" in result["content"][0]["text"]
    assert result["_meta"]["ui"]["resourceUri"] == APPROVAL_UI_URI
    resource = await request(
        handler, REQUESTER, "resources/read", {"uri": APPROVAL_UI_URI}, modern
    )
    html = resource["result"]["contents"][0]["text"]
    assert 'data-review-origin="https://fixture.invalid"' in html
    assert "__COMMANDCORE_APPROVAL_ORIGIN__" not in html
    cancel = await request(
        handler,
        REQUESTER,
        "tools/call",
        {
            "name": "owner_jobs.cancel",
            "arguments": {"execution_id": data["execution_id"]},
        },
        modern,
    )
    assert cancel["result"]["structuredContent"]["status"] == "cancelled"
    assert store.approver_pending(owner="alice", approver_client="fixture-phone") == []


@pytest.mark.asyncio
async def test_disabled_and_wrong_clients_never_discover_or_call(fixture):
    tools, adapter, _ = fixture
    disabled = MCPHandler(tools, SimpleNamespace(inc=lambda n: None), "candidate")
    active = MCPHandler(
        tools, SimpleNamespace(inc=lambda n: None), "candidate", owner_job_mcp=adapter
    )
    for handler, principal in (
        (disabled, REQUESTER),
        (active, OTHER),
        (active, APPROVER),
        (active, Principal("alice", auth_kind="bootstrap-bearer")),
    ):
        listed = await request(handler, principal, "tools/list", {})
        assert not (
            APPROVAL_TOOL_NAMES & {x["name"] for x in listed["result"]["tools"]}
        )
        resources = await request(handler, principal, "resources/list", {})
        assert APPROVAL_UI_URI not in {
            x["uri"] for x in resources["result"]["resources"]
        }
        res = await request(
            handler,
            principal,
            "tools/call",
            {
                "name": "owner_jobs.request",
                "arguments": {
                    "device_id": DEVICE,
                    "command": "id -u",
                    "timeout_ms": 1000,
                },
            },
        )
        assert res["result"]["isError"]
    bad = await request(active, OTHER, "resources/read", {"uri": APPROVAL_UI_URI})
    assert "error" in bad


@pytest.mark.asyncio
async def test_ineligible_device_and_sensitive_preview(fixture):
    tools, adapter, _ = fixture
    handler = MCPHandler(
        tools, SimpleNamespace(inc=lambda n: None), "candidate", owner_job_mcp=adapter
    )
    params = {
        "name": "owner_jobs.request",
        "arguments": {"device_id": DEVICE, "command": "id -u", "timeout_ms": 1000},
    }
    tools.device["platform"] = "Windows"
    result = await request(handler, REQUESTER, "tools/call", params)
    assert result["result"]["isError"]
    tools.device["platform"] = "Linux"
    tools.device["permission_profile"] = "FULL_CONTROL"
    result = await request(handler, REQUESTER, "tools/call", params)
    assert result["result"]["isError"]
    tools.device["permission_profile"] = "STANDARD"
    params["arguments"]["command"] = "API_TOKEN=fixture-secret id -u"
    result = await request(handler, REQUESTER, "tools/call", params)
    serialized = json.dumps(result)
    assert "fixture-secret" not in serialized
    assert (
        result["result"]["structuredContent"]["command_preview"]["visibility"]
        == "redacted"
    )


@pytest.mark.asyncio
async def test_other_client_cannot_read_or_cancel_request(fixture):
    tools, adapter, store = fixture
    pending = store.create(
        owner="alice",
        requester_client="fixture-requester",
        approver_client="fixture-phone",
        device_id=DEVICE,
        audience=AUDIENCE,
        arguments={"command": "id -u", "timeout_ms": 1000},
    )
    handler = MCPHandler(
        tools, SimpleNamespace(inc=lambda n: None), "candidate", owner_job_mcp=adapter
    )
    for tool in ("owner_jobs.status", "owner_jobs.cancel"):
        result = await request(
            handler,
            OTHER,
            "tools/call",
            {"name": tool, "arguments": {"execution_id": pending["execution_id"]}},
        )
        assert result["result"]["isError"]
    assert (
        len(store.approver_pending(owner="alice", approver_client="fixture-phone")) == 1
    )
