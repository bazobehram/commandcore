# Gemini & Google Antigravity

Status: **LIVE** (Streamable HTTP Remote MCP + Antigravity Plugin).

CommandCore connects to **Google Antigravity** (App, IDE, and `agy` CLI) and any Gemini client that supports remote Streamable HTTP MCP servers with OAuth 2.1 + PKCE.

## Google Antigravity

Configure the `commandcore` remote MCP server in your Antigravity plugin or `mcp_config.json`:

```json
{
  "mcpServers": {
    "commandcore": {
      "serverUrl": "https://commandcore.app/mcp/core"
    }
  }
}
```

Replace `https://commandcore.app/mcp/core` with your own deployment URL if self-hosting.

## Gemini CLI / Generic Gemini Surfaces

Point any remote-MCP-capable Gemini client at:

```text
https://commandcore.app/mcp/core
```

CommandCore supports both **Dynamic Client Registration (RFC 7591, PKCE-only)** and **Client ID Metadata Documents (CIMD)** via `/.well-known/oauth-protected-resource` discovery.
