# Cursor & VS Code (GitHub Copilot)

Status: **LIVE** via the **Official MCP Registry** (`app.commandcore/commandcore`).

CommandCore is published in the Official MCP Registry (`https://registry.modelcontextprotocol.io/v0.1/servers?search=app.commandcore`) and supports Streamable HTTP + OAuth 2.1 (PKCE + Dynamic Client Registration).

## Cursor

- **One-click install:** Open `cursor://anysphere.cursor-deeplink/mcp/install?name=CommandCore&config=eyJ1cmwiOiJodHRwczovL2NvbW1hbmRjb3JlLmFwcC9tY3AvY29yZSJ9`
- **Manual (`~/.cursor/mcp.json` or `.cursor/mcp.json`):**

```json
{
  "mcpServers": {
    "commandcore": {
      "url": "https://commandcore.app/mcp/core"
    }
  }
}
```

## VS Code & GitHub Copilot

- **Registry search:** Open the Extensions / MCP Gallery in VS Code and search for `app.commandcore/commandcore`.
- **Manual (`.vscode/mcp.json`):**

```json
{
  "servers": {
    "commandcore": {
      "type": "http",
      "url": "https://commandcore.app/mcp/core"
    }
  }
}
```

Replace `https://commandcore.app/mcp/core` with your own deployment URL when self-hosting.
