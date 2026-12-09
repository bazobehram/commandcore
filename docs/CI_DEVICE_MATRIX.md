# CI Device Matrix & On-Demand Test Devices

CommandCore provides two repeatable GitHub Actions workflows so developers and authorized automation can validate Linux `x86_64`, Linux `arm64`, and Windows `x86_64` device lifecycles without disrupting personal machines or Production accounts.

## 1. Automated CI Device Matrix (`.github/workflows/ci-device-matrix.yml`)

Runs on hosted runners across:
- `linux-x86_64` (`ubuntu-24.04`)
- `linux-arm64` (`ubuntu-22.04-arm`)
- `windows-x64` (`windows-latest`)

Each runner executes `tests/device_matrix_runner.py --mode matrix`, which verifies:
1. Signed Ed25519 release manifest verification (`verify-release` passes on valid binary and fails closed on tampered binary).
2. Isolated agent install root, `update-trust.json`, and local `policy.json`.
3. Short-lived one-time enrollment token issuance, agent enrollment, device approval, and WebSocket connection against an isolated loopback server.
4. Dynamic permission profile enforcement without agent reinstall (`READ_ONLY` denies `shell.exec` and allows `fs.read`; `STANDARD` allows `shell.exec` and `fs.write`).
5. Negative update check (`agent.update.stage` rejects untrusted/non-HTTPS manifest URLs).
6. Durable Ed25519 key rotation (`rotate-key`) preserving `device_id`.
7. Device revocation blocking subsequent reconnect attempts and guaranteed teardown of processes, tokens, and temporary files.

## 2. On-Demand Temporary Test Device (`.github/workflows/launch-test-device.yml`)

Manual `workflow_dispatch` workflow with strict safety guardrails:
- **Selectable OS:** `linux-x86_64`, `linux-arm64`, or `windows-x64`.
- **Selectable Profile:** `READ_ONLY` or `STANDARD`.
- **Bounded Duration:** `1` to `20` minutes (hard `30`-minute job timeout).
- **Two Modes:**
  - `ephemeral-local-server` (default): self-contained loopback server + isolated owner account + automatic revocation on exit.
  - `isolated-test-server`: connects to a dedicated staging/sandbox CommandCore instance configured via the `test-device-sandbox` GitHub Environment (`TEST_DEVICE_SERVER_URL`, short-lived one-time `TEST_DEVICE_ENROLLMENT_TOKEN`, and optional `TEST_DEVICE_REVOKE_TOKEN`), installs the signed agent through the real public installer (`/install/linux` or `/install/windows`), and always revokes + uninstalls in `if: always()`.
- **Production Protection:** Explicitly blocks `commandcore.app` and `*.commandcore.app` so Production accounts and personal devices are never targeted.

## 3. GitHub Actions Usage Policy & Hardware Boundaries

Hosted runners are strictly for bounded, automated testing — never as persistent remote desktop or production compute hosts. Use dedicated disposable VMs or physical hardware when testing:
- Interactive Windows UAC elevation and privileged SCM helper lifecycle.
- Graphical desktop sessions (`X11`/`Wayland`/Windows desktop logon, screenshots, keyboard/mouse injection).
- Real OS reboot persistence and physical device network recovery.
