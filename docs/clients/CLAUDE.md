# Claude

Status: **LIVE VERIFIED** (Claude Web & Desktop via Remote MCP / Custom Connector).

CommandCore supports Claude's native OAuth 2.1 + PKCE + Client ID Metadata Document (CIMD) flow out of the box with no custom proxy or Claude-specific shortcuts.

## Quick Setup (Claude Web & Desktop)

1. Open **Claude** → **Settings** → **Connectors** → **Add custom connector**.
2. Enter:
   - **Name:** `CommandCore`
   - **Remote MCP server URL:** `https://commandcore.app/mcp/core` *(or your self-hosted `<origin>/mcp/core`)*
3. Click **Connect**, sign in with your CommandCore account, and approve the OAuth consent prompt.
4. Start a new chat and ask Claude: *"List the devices connected to my CommandCore account."*

## Inline MCP Apps Cards

CommandCore serves adaptive dark/light MCP Apps inline cards (`operation-receipt`, `shell.exec`, and live execution timelines) with automatic height sizing and secret redaction directly inside Claude chats.

## Flow

~~~text
Claude (CIMD + OAuth 2.1 PKCE)
  -> CommandCore Identity & MCP (/mcp/core)
  -> 4-layer device authorization
  -> Enrolled Agent (outbound WebSocket)
~~~
