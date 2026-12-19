# Codex

Status: **LIVE** (Streamable HTTP + OAuth 2.1 PKCE / DCR).

Configure Codex to connect to CommandCore as a standard Streamable HTTP MCP server:

```text
https://commandcore.app/mcp/core
```

CommandCore advertises standard RFC 9728 protected-resource metadata (`/.well-known/oauth-protected-resource`) and RFC 8414 authorization-server metadata with PKCE (`S256`), Dynamic Client Registration (DCR), and Client ID Metadata Documents (CIMD).

## Configuration Example

```json
{
  "mcpServers": {
    "commandcore": {
      "type": "http",
      "url": "https://commandcore.app/mcp/core"
    }
  }
}
```

Replace `https://commandcore.app/mcp/core` with your own deployment URL when self-hosting.
