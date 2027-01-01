# CI Device Matrix & On-Demand Test Devices

CommandCore provides two repeatable GitHub Actions workflows so developers and authorized automation can validate Linux `x86_64`, Linux `arm64`, and Windows `x86_64` device lifecycles without disrupting personal machines or Production accounts.

## 1. Automated CI Device Matrix (`.github/workflows/ci-device-matrix.yml`)

Select an exact operating system and architecture in GitHub Actions → **CI Device Matrix** → **Run workflow**, or select `core` (three baseline targets) or `all` (eight hosted lifecycle targets). Older `linux-x86_64`, `linux-arm64`, and `windows-x64` inputs remain aliases for the baseline.

| Release target | CPU | GitHub runner |
|---|---|---|
| Ubuntu 22.04 | x64 / ARM64 | `ubuntu-22.04` / `ubuntu-22.04-arm` |
| Ubuntu 24.04 | x64 / ARM64 | `ubuntu-24.04` / `ubuntu-24.04-arm` |
| Ubuntu 26.04 | x64 / ARM64 | `ubuntu-26.04` / `ubuntu-26.04-arm` |
| Windows Server 2022 | x64 | `windows-2022` |
| Windows Server 2025 | x64 | `windows-2025` |

Relevant PRs run the three baseline fixtures; relevant pushes to main and manual `all` runs exercise all eight. Select READ_ONLY or STANDARD; the privileged helper and genuine local approval are deliberately separate gates. Parallelism is capped at four. All jobs use GitHub-hosted runners, read-only repository permissions, loopback-only fixtures, and no production secrets. These are named test targets, not newly certified support claims.

Each runner executes `tests/device_matrix_runner.py --mode matrix`, which verifies:
1. Signed Ed25519 release manifest verification (`verify-release` passes on valid binary and fails closed on tampered binary).
2. Isolated agent install root, `update-trust.json`, and local `policy.json`.
3. Short-lived one-time enrollment token issuance, agent enrollment, device approval, and WebSocket connection against an isolated loopback server.
4. Dynamic permission profile enforcement without agent reinstall (`READ_ONLY` denies `shell.exec` and allows `fs.read`; `STANDARD` allows `shell.exec` and `fs.write`).
5. Negative update check (`agent.update.stage` rejects untrusted/non-HTTPS manifest URLs).
6. Durable Ed25519 key rotation (`rotate-key`) preserving `device_id`.
7. Device revocation blocking subsequent reconnect attempts and guaranteed teardown of processes, tokens, and temporary files.

### Release-specific evidence

Every selected job records its exact source commit, actual runner OS and architecture, image version, permission profile, Agent version, and individual lifecycle assertions. The workflow publishes a downloadable JSON compatibility summary and GitHub Actions job summary on every attempted matrix. An unexpected OS/architecture, failed/missing check, stale or duplicate evidence, or absent result fails the rollup. A missing artifact is **NOT_TESTED**, not PASS. Unimplemented platforms never appear as passed.

The existing separate [Linux clean-image preflight](../.github/workflows/linux-onboarding-preflight-matrix.yml) checks distro prerequisites on minimal Ubuntu and Debian images on both architectures. It does not enroll a real device or prove a complete installer lifecycle. The new hosted matrix still invokes the native lifecycle fixture rather than the entire Workspace Add Device flow. The next lab stages must add clean-image public installer + OAuth account enrollment/approval, both allowed/denied permission operations, update/rollback and complete uninstall/re-enrollment; supported-version policy and exact artifacts must bind to the test report. Android emulators and macOS runners require platform-specific lifecycle adapters, not reuse of Linux assumptions. For Windows desktop UAC, macOS TCC dialogs, reboot, and physical Android/background behavior, use dedicated disposable hardware/VM acceptance. Keep untested and unsupported tuples visibly separate.

No public-repo self-hosted runners, production enrollment tokens, real personal devices, or signing keys are required. See [GitHub runner limitations](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) (hosted Windows UAC is disabled; hosted Linux/macOS have passwordless sudo).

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
