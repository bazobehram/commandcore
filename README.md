# CommandCore

<img src="assets/branding/commandcore-mark.png" alt="CommandCore turquoise octopus logo" width="96">

<p align="center">
  <img src="assets/branding/commandcore-architecture-animated.svg" alt="Animated CommandCore architecture: MCP clients connect through an OAuth-protected control plane to authorized Linux and preview Windows devices" width="100%">
</p>

[![CI](https://github.com/bazobehram/commandcore/actions/workflows/ci.yml/badge.svg)](https://github.com/bazobehram/commandcore/actions/workflows/ci.yml)
[![Repository policy](https://github.com/bazobehram/commandcore/actions/workflows/repository-policy.yml/badge.svg)](https://github.com/bazobehram/commandcore/actions/workflows/repository-policy.yml)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-app.commandcore%2Fcommandcore-0A8A75?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0.1/servers?search=app.commandcore)
[![Glama MCP Server](https://glama.ai/mcp/servers/bazobehram/commandcore/badge)](https://glama.ai/mcp/servers/bazobehram/commandcore)
[![mcpservers.org](https://img.shields.io/badge/mcpservers.org-Listed-0A8A75)](https://mcpservers.org/servers/commandcore-app)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-0A8A75.svg)](LICENSE)
[![Free & Open Source](https://img.shields.io/badge/pricing-Free%20%26%20Unlimited-1e2226.svg)](https://commandcore.app)

**Free, unlimited, open-source remote computer control for AI and MCP clients.**

CommandCore connects any MCP-compatible AI client to one or more of your own
computers and servers through a vendor-neutral, OAuth 2.1-protected control plane.
Devices make outbound-only connections to the server, retain their own Ed25519
cryptographic identity, and enforce four independent permission layers.

CommandCore is free software licensed under **GNU AGPL-3.0-or-later** — use the
public instance at **[commandcore.app](https://commandcore.app)** for free with
unlimited devices, or self-host the entire stack on your own server.

> **Project status:** `v0.9.6` release family. Linux is the primary supported
> platform. Windows support is a preview. Interactive desktop control is
> experimental and is not yet part of the stable support promise.

## Connect from any AI client

**[Install CommandCore in ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917)** — the official published plugin for the hosted service. Connect your CommandCore account and manage only the devices you authorize.

Use our hosted endpoint **`https://commandcore.app/mcp/core`** (Streamable HTTP · OAuth 2.1 with PKCE, DCR & CIMD) or your own self-hosted URL:

| Platform | Status | Quick Setup | Guide |
| :--- | :--- | :--- | :--- |
| ![ChatGPT](https://img.shields.io/badge/ChatGPT-10A37F?style=flat-square&logo=openai&logoColor=white) | **Published**<br>Custom MCP: Live | [Install in ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917) · or add custom MCP server `https://commandcore.app/mcp/core` (OAuth) | [ChatGPT guide](docs/clients/CHATGPT.md) |
| ![Claude](https://img.shields.io/badge/Claude-D97757?style=flat-square&logo=claude&logoColor=white) | **Live** | `Settings → Connectors → Add custom connector` → `https://commandcore.app/mcp/core` | [Claude guide](docs/clients/CLAUDE.md) |
| ![Cursor](https://img.shields.io/badge/Cursor-111315?style=flat-square&logo=cursor&logoColor=white) | **Live** *(MCP Registry)* | [Add to Cursor](https://cursor.com/en/install-mcp?name=CommandCore&config=eyJ1cmwiOiJodHRwczovL2NvbW1hbmRjb3JlLmFwcC9tY3AvY29yZSJ9) · or search `app.commandcore/commandcore` | [Cursor & VS Code](docs/clients/CURSOR_VSCODE.md) |
| ![VS Code](https://img.shields.io/badge/VS%20Code%20%26%20Copilot-007ACC?style=flat-square&logo=visualstudiocode&logoColor=white) | **Live** *(MCP Registry)* | [Install in VS Code](https://vscode.dev/redirect/mcp/install?name=CommandCore&config=%7B%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fcommandcore.app%2Fmcp%2Fcore%22%7D) · or search `app.commandcore/commandcore` | [Cursor & VS Code](docs/clients/CURSOR_VSCODE.md) |
| ![Google Antigravity & Gemini](https://img.shields.io/badge/Antigravity%20%26%20Gemini-4285F4?style=flat-square&logo=googlegemini&logoColor=white) | **Live** | Connect remote MCP `https://commandcore.app/mcp/core` or install the Antigravity plugin | [Gemini & Antigravity](docs/clients/GEMINI.md) |
| ![Codex & Generic MCP](https://img.shields.io/badge/Codex%20%26%20Any%20MCP-0A8A75?style=flat-square&logo=modelcontextprotocol&logoColor=white) | **Live** | Official Registry: [`app.commandcore/commandcore`](https://registry.modelcontextprotocol.io/v0.1/servers?search=app.commandcore) | [Codex](docs/clients/CODEX.md) · [Generic MCP](docs/clients/GENERIC_MCP.md) |

<details>
<summary>Copy-paste MCP configuration (<code>mcp.json</code> for Cursor, VS Code, Windsurf, Codex)</summary>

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

</details>

## See CommandCore in action

These are **real interface captures** from the November 2026 CommandCore 1080p video demonstration. They are cropped, and machine names, private URLs, file paths, and selected command text have been replaced with generic examples for privacy. The underlying interface and results are real; these are **edited captures, not AI-generated mockups**. Select an image to view it at full resolution.

### 1. Discover your devices from ChatGPT

Ask an MCP-connected assistant to list your authorized machines and see their operating systems, status, and available capabilities — without copying terminal commands.

<p align="center">
  <a href="assets/readme/chatgpt-devices.png"><img src="assets/readme/chatgpt-devices.png" alt="Real ChatGPT session showing CommandCore devices.list and three connected Linux devices with capabilities" width="702"></a>
</p>

<sub>Recorded demo: FULL_CONTROL is enabled on the author's test devices; this is not the default permission recommendation.</sub>

### 2. Monitor your devices from the web workspace

The web interface provides a second view of the same devices: their online state, machine metrics, available tools, permission profiles, and recent execution activity.

<p align="center">
  <a href="assets/readme/workspace-overview.png"><img src="assets/readme/workspace-overview.png" alt="Actual CommandCore Workspace showing three connected machines, the selected server, hardware metrics, and navigation for Hardware, Activity, Access, and Files" width="900"></a>
</p>

### 3. Follow work through execution and verification

In this recorded example, the assistant set up a small test application and checked its service and HTTP result. The verification status and output are taken from that session. Private deployment paths and command arguments shown in the image have been anonymized.

<p align="center">
  <a href="assets/readme/agent-task-completed.png"><img src="assets/readme/agent-task-completed.png" alt="Actual ChatGPT execution result showing deployment verification output and a completed temporary to-do app demonstration" width="693"></a>
</p>

<sub>The temporary to-do application in this historic walkthrough was later removed; this is an example workflow, not a currently hosted service.</sub>

For a longer tour, see the [video demonstration](https://youtu.be/kRVtG7oW1aQ) and explore the [public website](https://commandcore.app/).

## Why CommandCore?

Most computer-control MCP tools focus on one client talking to one machine.
CommandCore is designed as a control plane:

The architecture graphic at the top illustrates the request path: AI clients connect over MCP and OAuth to CommandCore, which authorizes operations and routes them to enrolled devices over outbound connections.

A single MCP endpoint can expose every device the authenticated account is
allowed to use. Adding a device does not require adding another MCP server to
each AI client.

### Core properties

- **Self-hosted control plane** - server, protocol, agent, and deployment tooling
  are in this repository.
- **Vendor-neutral MCP** - the control plane does not depend on one AI provider.
- **Multi-device by design** - enumerate, select, and operate authorized devices.
- **Outbound-only device transport** - enrolled devices do not need inbound
  command ports.
- **Cryptographic device identity** - each agent keeps its Ed25519 private key
  locally.
- **Layered authorization** - OAuth scope, account-to-device grant, server
  profile, and device-local ceiling all restrict effective authority.
- **Privilege separation on Linux** - optional FULL_CONTROL uses a separate
  local privileged helper rather than making the network-facing agent root.
- **Auditable operations** - remote work is associated with identity, device,
  request, and execution metadata.
- **Managed long-running jobs** - process handles and bounded output survive
  transport/server reconnects in the native Linux agent.
- **Signed agent releases** - integrity verification, versioned installation,
  health validation, and rollback are first-class lifecycle concerns.

## Security model

CommandCore intentionally does not treat enrollment as authorization.

~~~text
effective authority =
    OAuth scope
    AND account -> device grant
    AND server permission profile
    AND device-local permission ceiling
~~~

Profiles:

| Profile | Meaning |
|---|---|
| READ_ONLY | Inspect permitted state and files |
| STANDARD | Normal operating-system authority of the agent user |
| FULL_CONTROL | Explicit local privileged-helper opt-in |

STANDARD shell access is powerful: it has the same authority as the operating
system account running the agent. Run the agent as a dedicated unprivileged user
when stronger host separation is required.

Read [SECURITY.md](SECURITY.md), [Security model](docs/SECURITY_MODEL.md), and
[Threat model](docs/THREAT_MODEL.md) before exposing a deployment to untrusted
clients.

## Capabilities

The current Linux implementation covers:

- filesystem list/stat/read/write/patch/search/copy/move/delete;
- shell execution;
- managed processes, status, output, and cancellation;
- system information and metrics;
- upload/download transfer primitives;
- Git operations;
- device enrollment, revocation, reconnect, and key rotation;
- OAuth-protected MCP access and explicit device grants;
- signed agent installation/update/rollback;
- fleet/canary rollout primitives;
- optional privilege-separated Linux FULL_CONTROL.

Standalone Browser was retired pre-V1 so CommandCore focuses exclusively on real user-authorized devices, native desktop control, and locally installed device browsers.
Interactive desktop control and some platform administration remain experimental. The project
does not claim support from compilation alone; see the
[platform matrix](docs/PLATFORM_SUPPORT.md).

## Install with an AI agent

CommandCore includes a root-level [AGENTS.md](AGENTS.md) with repository-specific
instructions for coding and operations agents, plus a human-readable
[agent-assisted installation guide](docs/AGENT_ASSISTED_INSTALL.md).

A capable agent with access to the target server can inspect the machine,
prepare the deployment, start CommandCore, configure the pieces it has authority
to configure, and verify the result. Account-bound steps such as DNS ownership,
OAuth provider login, MFA, or permission decisions remain with the operator.

A portable starting prompt is:

~~~text
Clone https://github.com/bazobehram/commandcore.git and read AGENTS.md before
making any changes.

Install a self-hosted CommandCore server on this machine and make it usable for
remote MCP clients. Preserve the documented security model: keep the internal
application port private, use HTTPS/WSS for remote access, configure OAuth/OIDC
instead of leaving public bootstrap enabled, and do not enable FULL_CONTROL
unless I explicitly request it.

Inspect the machine first. Ask me only for account-bound information you cannot
safely infer. Verify /healthz and the MCP path, perform a read-only acceptance
test when a device is enrolled, and finish with the exact public URL, MCP URL,
Agent URL, OAuth status, permission ceiling, tests performed, rollback path, and
remaining manual steps.
~~~

`AGENTS.md` is a repository convention used by many coding agents, not a part
of the MCP protocol itself. Agents that do not load it automatically should be
explicitly told to read it first.

## Quick start

Choose two roles: the **server** hosts the panel, identity/grants, and MCP endpoint;
an **agent** runs on each computer you want to manage. They can share one Linux
machine. Running the server alone does not enroll or give control of that machine.

The source checkout is suitable for technical Linux operators. Remote setup also
requires HTTPS/WSS and an OAuth/OIDC provider. The signed agent installer needs a
separately published release feed; it is not enabled by the default Compose file.
See the [installation readiness review](docs/INSTALLATION_READINESS.md) before
choosing a platform or promising an unattended installation.

### 1. Run CommandCore

Requirements: Docker with Compose.

~~~bash
git clone https://github.com/bazobehram/commandcore.git
cd commandcore
cp .env.example .env

# Generate two different secrets and place them in .env:
./scripts/generate-secret.sh   # COMMANDCORE_API_TOKEN
./scripts/generate-secret.sh   # COMMANDCORE_PANEL_SESSION_SECRET

# Set the deployment URLs in .env, then:
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8787/healthz
~~~

The public example binds the application port to `127.0.0.1`. Public bootstrap
and recovery are disabled by default. For a loopback-only first-time onboarding
window, an operator may deliberately enable bootstrap, configure OAuth/OIDC, test
it, and disable bootstrap again before normal remote operation.

For internet-facing deployments, use HTTPS/WSS behind a reverse proxy and
configure an external OAuth/OIDC provider. See
[Self-hosting](docs/SELF_HOSTING.md), [Deployment](docs/DEPLOYMENT.md), and
[OAuth/MCP](docs/OAUTH_MCP.md).

### 2. Install an agent

A deployment can publish its signed Linux installer at its own CommandCore URL:

~~~bash
curl -fsSL https://commandcore.example.com/install/linux | sh -s -- --server https://commandcore.example.com
~~~

The installer verifies the signed release manifest and artifact, creates a
versioned user installation, configures a systemd user service, and opens the
device-enrollment flow. Replace commandcore.example.com with your deployment.

First confirm the operator has published the signed feed and pinned installer.
A fresh default server returns **404** for `/install/linux`. Operators should
follow [release-feed setup](docs/RELEASE_DOWNLOADS.md#publish-a-deployment-feed);
technical evaluators can use the [source agent workflow](docs/INSTALLATION.md#source-agent-evaluation-linux).

See [Installation](docs/INSTALLATION.md) for upgrade, rollback, uninstall, and
advanced installation details.

### 3. Connect an MCP client

Use the deployment MCP endpoint:

~~~text
https://commandcore.example.com/mcp
~~~

Then authenticate with the configured OAuth/OIDC provider and grant only the
devices and scopes the client needs.

Client guides:

- [ChatGPT](docs/clients/CHATGPT.md)
- [Claude](docs/clients/CLAUDE.md)
- [Cursor & VS Code (GitHub Copilot)](docs/clients/CURSOR_VSCODE.md)
- [Gemini & Google Antigravity](docs/clients/GEMINI.md)
- [Codex](docs/clients/CODEX.md)
- [Generic MCP](docs/clients/GENERIC_MCP.md)
- [Codex](docs/clients/CODEX.md)
- [Generic MCP clients](docs/clients/GENERIC_MCP.md)

Client product capabilities change independently of CommandCore. Each guide
distinguishes protocol support from live acceptance evidence.

## Platform status & device controls

Every CommandCore agent advertises its exact runtime capabilities so AI clients only see tools the device actually supports:

| Platform | Status | Supported device controls | Max ceiling |
|---|---|---|---|
| **Linux (x86_64 & ARM64)** | Supported release candidate | System telemetry, filesystem, shell & processes, Git, Docker, systemd services, packages, optional GUI desktop | `FULL_CONTROL` |
| **Windows (x86_64)** | Release candidate | System telemetry, filesystem, PowerShell & processes, Git, services, optional GUI desktop (single-command PowerShell installer) | `STANDARD` / `FULL_CONTROL`* |
| **macOS (Apple Silicon & Intel)** | Preview (CI candidate) | System telemetry, filesystem, shell & processes, Git via user-level `LaunchAgent` (`install/macos.sh`) | `STANDARD` |
| **Docker / NAS / Raspberry Pi** | Preview (CI candidate) | Non-root container (`agent/docker/`) for Synology, QNAP, TrueNAS, Unraid & Pi: telemetry, mounted workspace files, shell & Git | `STANDARD` |
| **Android (8.0+)** | Preview (live verified) | Native Kotlin APK (`agent/android/`): system & battery telemetry, app-sandboxed file read/write, no root required | `STANDARD` |
| **iOS / iPadOS (15+)** | Preview (CI candidate) | Native Swift / SwiftUI companion (`agent/ios/`): CryptoKit Ed25519, telemetry, app-sandboxed file read/write | `STANDARD` |

*\*Full capability and acceptance evidence is tracked in [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md).*

## CommandCore and Desktop Commander

CommandCore is not a fork of Desktop Commander. The projects solve overlapping
but different problems: Desktop Commander has a mature local computer-tool
surface, while CommandCore focuses on a self-hosted, multi-device remote control
plane with explicit identity, grants, policy, and agent lifecycle.

The comparison is intentionally factual rather than adversarial. See
[CommandCore and Desktop Commander](docs/COMPARISON_DESKTOP_COMMANDER.md).

## Documentation

Start with the [documentation index](docs/README.md). Important references:

- [Architecture](docs/ARCHITECTURE.md)
- [MCP contract](docs/MCP_CONTRACT.md)
- [Device protocol](docs/DEVICE_PROTOCOL.md)
- [Permissions](docs/PERMISSIONS.md)
- [Agent architecture](docs/AGENT_ARCHITECTURE.md)
- [Observability](docs/OBSERVABILITY.md)
- [Operator guide](docs/OPERATOR_GUIDE.md)
- [Self-hosting guide](docs/SELF_HOSTING.md)
- [CI device matrix & test devices](docs/CI_DEVICE_MATRIX.md)
- [Security audit report](docs/SECURITY_AUDIT.md)
- [Development](docs/DEVELOPMENT.md)
- [Release process](docs/RELEASE.md)
- [Master Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md) & [Privacy / Terms](apps/server/commandcore_server/legal_pages.py)

## Contributing

Contributions are welcome. Before opening a pull request, read
[CONTRIBUTING.md](CONTRIBUTING.md).

For your first fork and pull request, follow the
[step-by-step contributor workflow](CONTRIBUTING.md#first-contribution-fork-test-and-open-a-pr).
The repository's `AGENTS.md` provides additional boundaries for AI coding agents.

The project uses review-first development:

- changes arrive through pull requests;
- CI must pass;
- security-boundary changes require explicit security review;
- protocol changes require compatibility notes and tests;
- claims about platform support require real acceptance evidence;
- commits must carry a Signed-off-by line under the Developer Certificate of
  Origin policy described in CONTRIBUTING.md.

Sensitive vulnerabilities must **not** be reported in public issues. Follow
[SECURITY.md](SECURITY.md).

## License

CommandCore is licensed under the
[GNU Affero General Public License, version 3 or later](LICENSE).

If you modify CommandCore and make the modified program available to users over
a network, review the AGPL source-availability requirements that apply to that
use. Third-party dependencies retain their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[dependency licensing](docs/DEPENDENCY_LICENSES.md).
