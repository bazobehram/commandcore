# Self-Hosting CommandCore

**CommandCore is 100% free, unlimited, and open source (AGPLv3).** The hosted control plane (`https://commandcore.app`) and self-hosted deployments share the exact same codebase, MCP contract, security model, and native Rust agents — with zero license fees, zero device caps, and zero runtime dependencies on external CommandCore infrastructure.

## 1. Architecture Overview

```text
MCP clients (ChatGPT, Claude Code, Antigravity, Cursor, VS Code, etc.)
        |
   HTTPS + OAuth
        v
Reverse Proxy (Caddy / Nginx with TLS)
        |
        v
CommandCore Server (127.0.0.1:8787) ---- SQLite (/data/commandcore.sqlite3)
        ^
        |
  Outbound WSS (/agent)
        |
CommandCore Rust Agents (Linux x86_64/arm64, Windows x86_64)
```

- **No inbound ports on enrolled devices:** Agents connect outbound over authenticated WSS (`wss://<your-domain>/agent`) using Ed25519 device keys.
- **Loopback-only application port:** The default `docker-compose.yml` binds CommandCore strictly to `127.0.0.1:8787` with `no-new-privileges:true` and `cap_drop: [ALL]`.

## 2. Resource Requirements

| Component | Minimum | Recommended | Storage |
|---|---|---|---|
| CommandCore control plane (server + SQLite + web UI) | 1 vCPU, 512 MB RAM | 2 vCPU, 1 GB RAM | 2 GB SSD (DB + logs) |
| Reverse proxy (Caddy or Nginx) | 0.25 vCPU, 128 MB RAM | 0.5 vCPU, 256 MB RAM | 100 MB |
| Native Rust Agent (per Linux/Windows device) | < 1% idle CPU, ~25 MB RAM | 64 MB RAM headroom | ~50 MB |

## 3. Quickstart with Docker Compose

### Step 1 — Clone and configure `.env`

```bash
git clone https://github.com/bazobehram/commandcore.git
cd commandcore
cp .env.example .env
chmod 600 .env
```

Generate two distinct high-entropy secrets and place them into `.env`:

```bash
./scripts/generate-secret.sh   # -> COMMANDCORE_API_TOKEN
./scripts/generate-secret.sh   # -> COMMANDCORE_PANEL_SESSION_SECRET
```

Set your canonical public URLs in `.env`:

```dotenv
COMMANDCORE_PUBLIC_BASE_URL=https://commandcore.example.com
COMMANDCORE_MCP_BASE_URL=https://commandcore.example.com/mcp
COMMANDCORE_AGENT_BASE_URL=wss://commandcore.example.com/agent
COMMANDCORE_PANEL_COOKIE_SECURE=true
```

> For local-only loopback evaluation (without HTTPS), use `http://127.0.0.1:8787`, `ws://127.0.0.1:8787/agent`, and set `COMMANDCORE_PANEL_COOKIE_SECURE=false` **only** for loopback HTTP testing.

### Step 2 — Start with TLS Reverse Proxy

**Option A — Automatic HTTPS with Caddy (recommended):**

```bash
cp docs/self-hosting/Caddyfile.example ./Caddyfile
# Edit ./Caddyfile and replace commandcore.example.com with your domain
docker compose -f docker-compose.yml -f docs/self-hosting/docker-compose.caddy.yml up -d --build
```

**Option B — Existing Nginx + Certbot (or pre-built GHCR image):**

```bash
docker compose up -d --build
# Or pull the pre-built release image: ghcr.io/bazobehram/commandcore:latest
# Adapt docs/self-hosting/nginx.conf.example into /etc/nginx/sites-enabled/commandcore.conf
# Reload nginx after verifying with `nginx -t`
```

### Step 3 — Verify Health

```bash
curl -fsS http://127.0.0.1:8787/healthz
# Expected: {"status":"ok","version":"...","agents_online":0}
```

## 4. Authentication & MCP Integration

CommandCore separates website authentication, MCP client authorization, and device permission profiles:

1. **First-time bootstrap (fail-closed by default):** `COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED` and `COMMANDCORE_RECOVERY_ENABLED` default to `false`. Enable bootstrap deliberately only during your controlled initial setup window, then set it back to `false`.
2. **Remote MCP OAuth/OIDC:** Set `COMMANDCORE_OAUTH_ENABLED=true` along with `COMMANDCORE_OAUTH_ISSUER`, `COMMANDCORE_OAUTH_AUDIENCE`, `COMMANDCORE_OAUTH_JWKS_URL`, `COMMANDCORE_OAUTH_AUTHORIZATION_SERVERS`, and `COMMANDCORE_PANEL_OAUTH_CLIENT_ID` from your chosen OIDC provider. See [OAUTH_MCP.md](OAUTH_MCP.md).
3. **Connecting MCP clients:** Point any standards-compliant MCP client (ChatGPT, Claude, Cursor, VS Code / Copilot, Google Antigravity, Codex CLI, Windsurf) to:
   - `https://<your-domain>/mcp/core` (recommended focused core toolset) or `https://<your-domain>/mcp` (full toolset)
   - Client guides: [Cursor & VS Code](clients/CURSOR_VSCODE.md) · [Claude](clients/CLAUDE.md) · [ChatGPT](clients/CHATGPT.md) · [Gemini & Antigravity](clients/GEMINI.md) · [Codex](clients/CODEX.md) · [Generic MCP](clients/GENERIC_MCP.md)

## 5. Self-Hosted Signed Agent Distribution & Local Trust

Self-hosted operators do **not** need to trust or download binaries from `commandcore.app`. You can sign and serve your own Linux (`x86_64`, `arm64`) and Windows (`x86_64`) Agent releases:

1. **Generate an offline Ed25519 signing keypair** on a dedicated offline workstation (never store the private key on the internet-facing server):
   ```bash
   openssl genpkey -algorithm ED25519 -out release-ed25519-private.pem
   chmod 600 release-ed25519-private.pem
   ```
2. **Build and sign** your native Rust Agent manifests using the release scripts documented in [RELEASE_SIGNING.md](RELEASE_SIGNING.md) and [RELEASE_DOWNLOADS.md](RELEASE_DOWNLOADS.md).
3. **Mount the signed distribution directory read-only** in `docker-compose.yml` (`./distribution:/distribution:ro`) and set `COMMANDCORE_DISTRIBUTION_DIR=/distribution` in `.env`.
4. CommandCore automatically verifies signatures and serves `/install/linux`, `/install/linux-ready`, `/install/windows-standard-ready`, `/releases/agent/manifest.json`, and `/releases/windows-agent/<version>/manifest.json` from your own domain.

### Device Permissions (`READ_ONLY`, `STANDARD`, `FULL_CONTROL`)

- `FULL_CONTROL` is an explicit local opt-in protected by an authenticated OS-native privileged helper (`commandcore-helper.service` on Linux, `CommandCorePrivilegedHelper` LocalSystem service on Windows).
- Never run the network-facing user agent as `root` or Administrator directly.
- Once local administrator/UAC approval prepares the helper, device owners can switch between `READ_ONLY`, `STANDARD`, and `FULL_CONTROL` directly from the web dashboard without reinstalling the agent.

## 6. Storage, Backup & Restore

Operational state lives in SQLite at `/data/commandcore.sqlite3` (and compact UI task history at `/data/ui-tasks.sqlite3`) inside the `commandcore-data` Docker volume. Device private keys remain strictly on enrolled devices and are never stored on the server.

### Online Backup (Zero Downtime)

```bash
mkdir -p ./backups && chmod 700 ./backups
TS=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec -T commandcore python3 -c "
import sqlite3
src = sqlite3.connect('/data/commandcore.sqlite3')
dst = sqlite3.connect('/tmp/backup.sqlite3')
src.backup(dst)
dst.close(); src.close()
"
docker compose cp commandcore:/tmp/backup.sqlite3 "./backups/commandcore-${TS}.sqlite3"
docker compose exec -T commandcore rm -f /tmp/backup.sqlite3
chmod 600 "./backups/commandcore-${TS}.sqlite3"
```

Back up your `.env` (encrypted, outside Git) alongside the SQLite snapshot.

### Verified Restore

```bash
docker compose stop commandcore
docker run --rm -v "$(docker compose config --volumes | head -n1 | xargs -I{} echo $(basename "$PWD")_{}):/data"   -v "$PWD/backups:/backups:ro" alpine:3.21   sh -c 'cp "/backups/commandcore-<TIMESTAMP>.sqlite3" /data/commandcore.sqlite3 && chmod 600 /data/commandcore.sqlite3'
docker compose start commandcore
curl -fsS http://127.0.0.1:8787/healthz
```

## 7. Updating & Rolling Back

1. Take an online backup (Section 6) before upgrading.
2. Pull the reviewed release tag or commit and rebuild:
   ```bash
   git fetch --tags
   git checkout <release-tag>
   docker compose up -d --build
   curl -fsS http://127.0.0.1:8787/healthz
   ```
3. **Rollback:** Check out the previous tag, run `docker compose up -d --build`, and restore the pre-upgrade SQLite backup if a schema change occurred.

## 8. Uninstalling

```bash
# Stop and remove containers (preserves data volume by default)
docker compose down

# To permanently delete all server data volumes as well:
docker compose down -v
```

To remove enrolled agents from devices, run the platform uninstaller (`uninstall-linux.sh` or `uninstall-windows.ps1`) documented in [INSTALLATION.md](INSTALLATION.md).
