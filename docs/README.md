# CommandCore Documentation

**CommandCore is 100% free, unlimited, and open source (AGPLv3).** Connect your own Linux and Windows machines to ChatGPT, Claude, Cursor, VS Code, Google Antigravity, Codex CLI, or any MCP client — with per-device permissions you control from one workspace.

---

## Quick Start (2 Minutes)

1. **Open your workspace:** Sign in at [commandcore.app/workspace/](https://commandcore.app/workspace/) (or self-host with [Docker](SELF_HOSTING.md)).
2. **Connect a machine:** Click **Add device**, run the single Linux or Windows install command, and approve the verification code in your browser.
3. **Connect your AI client:** [Install CommandCore in ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917) for the hosted service, or point any compatible MCP client to **`https://commandcore.app/mcp/core`** and sign in via OAuth 2.1:

```json
{
  "mcpServers": {
    "commandcore": {
      "url": "https://commandcore.app/mcp/core"
    }
  }
}
```

> Official MCP Registry ID: **`app.commandcore/commandcore`** · Zero API keys, zero device limits, zero paywalls.

---

## Connect Your AI Client

| Client | Quick Setup | Detailed Guide |
|---|---|---|
| **Cursor** | [Add to Cursor (1-click)](https://cursor.com/en/install-mcp?name=commandcore&config=eyJ1cmwiOiJodHRwczovL2NvbW1hbmRjb3JlLmFwcC9tY3AvY29yZSJ9) or add URL to `~/.cursor/mcp.json` | [Cursor & VS Code Guide](clients/CURSOR_VSCODE.md) |
| **VS Code & Copilot** | [Add to VS Code (1-click)](https://vscode.dev/redirect/mcp/install?name=commandcore&config=%7B%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fcommandcore.app%2Fmcp%2Fcore%22%7D) | [Cursor & VS Code Guide](clients/CURSOR_VSCODE.md) |
| **Claude** | `Settings → Connectors → Add custom connector` → `https://commandcore.app/mcp/core` | [Claude Guide](clients/CLAUDE.md) |
| **ChatGPT** | [Install the official ChatGPT plugin](https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917) · custom MCP also supported | [ChatGPT Guide](clients/CHATGPT.md) |
| **Google Antigravity & Gemini** | Add `https://commandcore.app/mcp/core` to `mcp_config.json` | [Gemini & Antigravity Guide](clients/GEMINI.md) |
| **Codex CLI & Windsurf** | `codex mcp add` or paste the `mcp.json` snippet above | [Codex Guide](clients/CODEX.md) |
| **Any MCP Client** | Streamable HTTP + OAuth 2.1 / PKCE discovery | [Generic MCP Guide](clients/GENERIC_MCP.md) |

---

## Installation & Self-Hosting

- [Self-Hosting with Docker](SELF_HOSTING.md) — run the exact same open-source server on your own domain with Caddy or Nginx
- [Installation & Device Enrollment](INSTALLATION.md) — Linux and Windows native Rust agents, upgrades, and complete uninstall
- [Platform Support](PLATFORM_SUPPORT.md) — supported OS architectures and capability matrix
- [Deployment & Operations](DEPLOYMENT.md) — production HTTPS/WSS, TLS, and server operations
- [OAuth 2.1 & MCP Security](OAUTH_MCP.md) — OIDC discovery, DCR, CIMD, and least-privilege scopes

---

## Architecture, Security & Governance

- [System Architecture](ARCHITECTURE.md) and [Agent Architecture](AGENT_ARCHITECTURE.md)
- [Device Enrollment](DEVICE_ENROLLMENT.md) and [Per-Device Permissions (`READ_ONLY`, `STANDARD`, `FULL_CONTROL`)](PERMISSIONS.md)
- [MCP Contract](MCP_CONTRACT.md) and [Device Protocol](DEVICE_PROTOCOL.md)
- [Security Model](SECURITY_MODEL.md), [Threat Model](THREAT_MODEL.md), and [Security Audit Report](SECURITY_AUDIT.md)
- [Release Signing](RELEASE_SIGNING.md), [Linux Installer Verification](VERIFY_LINUX_INSTALLER.md), and [Release Downloads](RELEASE_DOWNLOADS.md)
- [Operator Guide](OPERATOR_GUIDE.md), [Agent Updates](AGENT_UPDATE.md), and [Observability](OBSERVABILITY.md)

---

## Contributors & Source Code

- [GitHub Repository & Walkthrough](https://github.com/bazobehram/commandcore)
- [Contributing & DCO Sign-off](https://github.com/bazobehram/commandcore/blob/main/CONTRIBUTING.md)
- [Development & Test Commands](DEVELOPMENT.md) · [Versioning](VERSIONING.md) · [Release Process](RELEASE.md)
- [Branding](BRANDING.md) · [Licensing (AGPLv3)](LICENSING.md)
- **Security reports:** Please use the private disclosure process in [SECURITY.md](https://github.com/bazobehram/commandcore/blob/main/SECURITY.md) rather than public issues.
