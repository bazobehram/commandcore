# CommandCore Docker / NAS / Raspberry Pi Agent

Run the native Rust CommandCore Agent inside a lightweight, non-root container (`linux/amd64` & `linux/arm64`) on any Docker host:

- **NAS devices**: Synology DSM, QNAP Container Station, TrueNAS Scale, Unraid
- **Single-board computers**: Raspberry Pi (ARM64), Orange Pi, Jetson, homelab servers
- **Isolated project sandboxes**: Mount only the folders you want your AI assistant to inspect or edit

## Quick Start (One Command)

```bash
docker run -d --name commandcore-agent --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -e COMMANDCORE_CONTROL_URL=https://commandcore.app \
  -v commandcore-agent-state:/var/lib/commandcore-agent \
  ghcr.io/bazobehram/commandcore-agent:latest
docker logs -f commandcore-agent
```

Add `-v /path/to/folder:/workspace:rw` to mount a specific host directory inside the container workspace.

1. Copy the **verification code** or open the **approval link** printed in `docker logs -f commandcore-agent`.
2. Approve the device in [https://commandcore.app/workspace/](https://commandcore.app/workspace/).
3. The container persists its Ed25519 identity in the `commandcore-agent-state` volume and reconnects automatically across restarts.

## Docker Compose

```bash
docker compose -f agent/docker/docker-compose.agent.yml up -d
docker logs -f commandcore-agent
```

## Security & Capabilities

- Runs as non-root UID `10001` (`commandcore`) with `no-new-privileges:true`.
- Default permission ceiling is **`STANDARD`** (filesystem, shell, git, process list, system telemetry inside the container).
- Host Docker/systemd control is **disabled by default** — never mount `/var/run/docker.sock` unless you explicitly intend to grant container management.
