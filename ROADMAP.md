# CommandCore — Master Roadmap, Architecture and Development Mission

This file is the canonical roadmap and shared source of truth for all CommandCore contributors and development agents (including Gemini, ChatGPT, Codex, Claude Code, and Antigravity). Preserve its objectives, requirements, and acceptance criteria across phases; update status sections only with verified progress.

## 1. Product Vision

CommandCore is a general-purpose, cross-platform device management and AI execution infrastructure that allows users to connect their own computers, servers, and eventually mobile devices to AI agents through MCP.

It is not merely a remote terminal or coding assistant.

AI agents should be able to operate authorized devices, execute commands, manage files, develop software, control desktop applications, interact with browsers, manage containers and services, and perform complex autonomous workflows according to user-defined permissions.

CommandCore must support both:

- Managed cloud service at `https://commandcore.app`
- Open-source, independently self-hosted deployments

Both distributions must provide the same core capabilities and share the same codebase.

## 2. Infrastructure and Architecture

### Primary Development Environment

- Primary development, local build, and test environment with canonical working checkouts.
- Hosts the legacy Private CommandCore reference instance used as the historical functional and UX reference during migration.
- Do not break the Private reference instance during development.
- Private reference infrastructure will be archived and decommissioned only after Production passes final Phase 9 acceptance.
- Preserve unrelated host services.

### Production Host (`https://commandcore.app`)

- Dedicated Production host operating independently of the development environment.
- Public service: `https://commandcore.app` (MCP endpoint: `https://commandcore.app/mcp`).
- GitHub-based verified admission and automated deployment pipeline.
- No development workloads or permanent runtime dependencies on the development environment.

### Dedicated Offline Release Signing Environment

- Isolated offline Ed25519 release signing environment using the existing trusted release signing key.
- Private signing keys must never leave the offline signing environment.
- Release bundles may be prepared and provenance-verified remotely, but offline signing always requires explicit owner authorization.
- Avoid unnecessary signing cycles by coordinating native agent release changes into properly versioned releases.

### GitHub Repositories and Identity Policy

Canonical repositories:

- `bazobehram/commandcore` (application, agents, installers, web workspace, docs, CI)
- `bazobehram/commandcore-deploy` (release admission, verification, and deployment definitions)

Mandatory automated identity policy:

- All automated commits, pushes, pull requests, comments, reviews, merges, and branch operations must use **CommanderCore Bot** (`commandercore-bot[bot]`).
- Production deployment operations must use **`commandcore-deploy-bot`**.
- The repository owner's personal GitHub account is strictly read-only for automated operations.
- Never fall back to personal credentials if bot authentication fails.

## 3. Master Roadmap

### Phase 1 — Development & CI/CD Automation

**Objective:** Establish a reliable, automated development and deployment lifecycle.

**Requirements:**

- Develop through isolated branches and pull requests.
- Use GitHub as the canonical source of truth.
- Run automated CI, security, and compatibility checks.
- Automatically deploy eligible merged changes to Production.
- Preserve signed release provenance and admission policies.
- Maintain deployment health verification, backups, and rollback.
- Avoid unnecessary manual root operations for routine deployments.
- Keep Production independent of the development environment.
- Ensure development changes do not unexpectedly break the Private reference.

**Acceptance:**

- Eligible merged changes automatically reach Production.
- Failed checks prevent unsafe deployment.
- Deployment identity and provenance are verifiable.
- Rollback and restart recovery work correctly.

**Current status:** Operational and verified live (unattended promotion from `485ebcabcf` to `74f963dc0a64` completed in 9.22s with DB backup, migration compatibility check, and 7/7 runtime verification checks passing). Continue improving exceptional executor maintenance and release processes when necessary.

---

### Phase 2 — Linux & Windows Device Management

**Objective:** Make device onboarding and management simple enough for ordinary users.

**Requirements:**

- Users sign in through the current Better Auth-based authentication system.
- MCP authorization remains separate from website authentication.
- Users add devices through the web dashboard.
- Linux installation must require one copy-and-paste command.
- Windows installation must require one copy-and-paste PowerShell command or an equivalent simple downloadable installer.
- Automatically install necessary agent components and privileged helpers.
- `FULL_CONTROL` is the default requested device profile, subject to legitimate local administrator authorization.
- Support `READ_ONLY`, `STANDARD`, and `FULL_CONTROL`.
- Permissions belong to device access, not the user's general account.
- Users must be able to change device permissions directly from the dashboard without repeatedly running terminal commands.
- Device registration, removal, revocation, and reconnection must work reliably.
- Signed agent updates must support stage, activate, and rollback.
- Updates must preserve device identity and authorized permissions.
- Support Linux `x86_64`, Linux `arm64`, and Windows `x86_64` initially.
- Correctly migrate legacy Python agents to Rust agents (including systemd drop-in cleanup).
- Do not weaken OS-level security mechanisms to obtain privileged access.

**Acceptance:**

- A new user can connect Linux and Windows devices without developer assistance.
- `FULL_CONTROL` works after required local authorization.
- Permission changes are enforced by the server, agent, and helper.
- Signed updates preserve device identity.
- Revoked devices cannot reconnect using revoked credentials.

**Current status:** `0.9.0-rc9` signed Linux (`x86_64`, `arm64`) and Windows (`x86_64`) releases are published live on Production. Live Linux RC8-to-RC9 upgrade preserved device identity and `FULL_CONTROL`, and enabled local update trust (`update-trust.json`, `0600`). Native Windows CI (SCM service + signed installer) passed. Real Windows interactive UAC enrollment and dashboard permission switching remain mandatory Phase 9 final acceptance tasks.

---

### Phase 3 — Private Feature Parity

**Objective:** Production must provide all functionality and established usability available in Private CommandCore.

**Requirements:**

- Compare Private and Production behavior, not just tool names.
- Preserve the complete MCP tool inventory (78 tools):
  - Shell execution.
  - Process management.
  - File management and transfer.
  - Git operations.
  - Docker and container management.
  - Package management.
  - System monitoring.
  - Service management.
  - System power operations.
  - Desktop screenshots.
  - Keyboard and mouse interaction.
  - Clipboard operations.
  - Desktop application control where supported.
  - Standalone server-side Browser.
  - Live browser interaction and visualization.
  - Live execution timeline.
  - Operation receipts.
  - Compact inline terminal cards.
  - Live Activity Workspace.
  - Persistent execution output and operation tracking.
- The Standalone Browser is a separate server-side browser capability. It must not be confused with controlling a browser installed on a connected physical device.
- Preserve rich ChatGPT MCP UI experiences, while also providing standard text and `structuredContent` responses for other MCP clients.
- Distinguish headless machine limitations from implementation defects.
- Native agent changes require appropriately versioned and signed releases. Never silently replace an existing immutable release.

**Acceptance:**

- Production provides functional parity with Private.
- Real tool calls work correctly.
- Inline cards and execution timelines render correctly.
- Standalone Browser works independently.
- Native desktop capabilities work on supported graphical environments.
- No regression in existing Private functionality.

**Current status:** In progress — not yet fully accepted. Server-side parity is deployed live on Production (`74f963dc0a64`, 78/78 MCP tools, Standalone Browser v2 dynamic worker pool active, inline receipt/timeline/shell framing parity verified). Full 47/47 Rust agent device tool parity (including `desktop.focus`, `desktop.pause`, `mouse.{move,drag,scroll}`, `docker.*`, `services.manage`, `system.{reboot,shutdown}`, plus Linux `XAUTHORITY` / `XDG_RUNTIME_DIR` discovery and `xsel`/`scrot` backends) is built and SLSA-provenance verified for `0.9.0-rc10`. Full Phase 3 acceptance awaits coordinated `0.9.0-rc10` offline signing, Production publication, and live native behavioral checks on graphical Linux and Windows hardware.

---

### Phase 4 — UI/UX Improvements

**Objective:** Deliver a polished, intuitive, and professional user experience.

**Requirements:**

- Review the complete Angular application.
- Improve login, registration, and onboarding.
- Simplify Add Device for Linux and Windows.
- Eliminate duplicated controls and confusing workflows.
- Improve permission selection and device management.
- Make the agent update process understandable.
- Improve dashboard responsiveness and mobile layouts.
- Improve logo, favicon, icons, and visual consistency.
- Preserve compact terminal output and useful execution cards.
- Improve Live Activity Workspace.
- Support clear operation progress, cancellation, and error messages.
- Preserve single-controller session behavior, idle handling, Take Control, and Resume where applicable.
- Improve accessibility and keyboard navigation.
- Do not redesign functional features merely for visual novelty.

**Acceptance:**

- A new user can understand and operate CommandCore without reading technical documentation.

**Current status:** Engineering implementation complete and verified in CI/unit tests (35/35 Angular Workspace tests + clean production bundle + owner-scoped `POST /api/jobs/{execution_id}/cancel` with Live Activity running-operations Stop button, pending-approvals dashboard indicator + `⌘K` shortcut, Workspace header `Update` pill, platform-aware Windows/Linux Full Control guidance, unified Windows `Available` badge, accessible sign-in error alerts, `aria-current` navigation semantics, and keyboard `:focus-visible` outlines). Remaining Phase 9 acceptance items: real-device mobile viewport verification, end-to-end live Stop/Resume/Take Control UX walk-through, and first-time user onboarding usability test.

---

### Phase 5 — Open Source & Self-hosted Distribution

**Objective:** Allow anyone to independently install and operate CommandCore.

**Requirements:**

- Managed and self-hosted editions share the same codebase and core features.
- Provide a straightforward Docker-based installation.
- Support user-owned domains and infrastructure.
- Document authentication, networking, TLS, configuration, and storage.
- Support local release signing and trust configuration where necessary.
- Provide backup, restore, update, and uninstall procedures.
- Remove dependencies on private infrastructure, accounts, domains, and credentials.
- Document resource requirements.
- Provide secure defaults.
- Make MCP integration configurable for self-hosted instances.

**Acceptance:**

- An independent user can deploy CommandCore on a clean server, connect devices, configure permissions, and use MCP without accessing managed infrastructure.

**Current status:** Engineering implementation complete and verified via isolated clean Docker Compose test (`docker-compose.yml` hardened with `127.0.0.1` loopback bind, `no-new-privileges:true`, `cap_drop: [ALL]`; drop-in Caddy and Nginx TLS reverse-proxy templates under `docs/self-hosting/`; complete `docs/SELF_HOSTING.md` covering resource requirements, TLS, OAuth/MCP, local offline release signing, online `sqlite3 .backup` + restore, update/rollback, and uninstall; clean container verified `/healthz` `200`, unauthenticated `/mcp` `401`, online backup `PRAGMA integrity_check=ok`, and restart recovery). Remaining Phase 9 acceptance item: clean external-server deployment with public TLS domain, OIDC login, and live device enrollment.

---

### Phase 6 — CI Test Matrix & On-demand Test Devices

**Objective:** Establish repeatable device testing without relying on physical personal computers for every development change.

**Requirements:**

- Use GitHub Actions hosted runners where suitable.
- Create or maintain `ci-device-matrix.yml`.
- Create `launch-test-device.yml` for controlled, temporary test devices.
- Cover Linux `x86_64`, `arm64`, and Windows initially.
- Allow authorized test workflows to select OS, permission profile, and bounded duration.
- Use isolated test accounts and short-lived, one-time enrollment credentials.
- Install signed agents using the actual public installation process.
- Temporary devices should appear in the appropriate isolated test environment.
- Test installation, connection, permissions, updates, execution, and removal.
- Automatically revoke credentials and clean up resources, including after failures.
- Never expose personal devices or long-lived Production credentials.
- Respect GitHub Actions usage policies; do not turn hosted runners into a general-purpose remote desktop service.
- Use dedicated VMs or real hardware when hosted runners cannot adequately test graphical desktops, UAC, reboot, or OS-specific behavior.

**Acceptance:**

- Developers and authorized agents can repeatedly validate supported device workflows without disrupting real users or existing devices.

**Status (Phase 6 — Engineering Complete & Verified):**
- Implemented cross-platform `.github/workflows/ci-device-matrix.yml` covering `linux-x86_64` (`ubuntu-24.04`), `linux-arm64` (`ubuntu-22.04-arm`), and `windows-x64` (`windows-latest`) via `tests/device_matrix_runner.py` (signed Ed25519 manifest & tamper verification, isolated enrollment, dynamic `READ_ONLY`/`STANDARD` permission transitions, negative untrusted-update check, key rotation, and revocation blocking reconnect).
- Implemented guarded on-demand `.github/workflows/launch-test-device.yml` (`workflow_dispatch`, bounded 1–20 minute duration, Production domain blocklist, `test-device-sandbox` environment isolation, and `if: always()` credential revocation + cleanup) and `docs/CI_DEVICE_MATRIX.md`.
- Interactive desktop, UAC, and reboot acceptance remain on dedicated VMs / real hardware in Phase 9.

---

### Phase 7 — Comprehensive Security Audit

**Objective:** Establish security readiness before public V1 release.

**Requirements:**

- Multi-tenant isolation and cross-account device access prevention.
- IDOR testing.
- Authentication and authorization review (Better Auth and MCP OAuth lifecycle).
- Token expiry, revocation, and replay protection.
- Server-side, agent-side, and helper-side permission enforcement.
- Privilege escalation prevention.
- Command, filesystem, and process authorization.
- File transfer and session isolation.
- Browser isolation and SSRF prevention.
- Container and network security.
- Release signing and supply-chain verification.
- Dependency and secret scanning.
- GitHub bot and deployment identity security.
- Rate limits and abuse prevention.
- Audit logging.
- Backup and rollback validation.
- Test with at least two isolated user accounts and verify denied operations actually fail.
- Security must be maintained throughout every phase; this phase is the comprehensive audit, not the first time security is considered.

**Acceptance:**

- No unresolved critical or high-risk release-blocking security defects. Important controls have negative tests and verifiable enforcement.

**Status (Phase 7 — Engineering & Audit Complete):**
- Remediated rate-limiting gaps on `POST /api/session` and `POST /api/agent/enroll` (`429 Retry-After: 60`) and added cross-origin login CSRF defense on `POST /api/session`.
- Added comprehensive two-account negative security test suite (`tests/test_phase7_security_audit.py`) covering 27 REST/MCP IDOR endpoints, delegated-grant escalation prevention, cookie/CSRF/OAuth boundaries, enrollment replay & WebSocket Ed25519/revocation enforcement, Browser SSRF egress blocking, rate limits, audit redaction, and container hardening invariants.
- Confirmed zero unresolved critical/high defects across `secret_scan.py --history`, `pip-audit`, `cargo audit`, and `check_workflow_action_pins.py`; documented full audit in `docs/SECURITY_AUDIT.md`.
- Live two-account Production acceptance walkthrough recorded for Phase 9.

---

### Phase 8 — Repository Cleanup & Documentation

**Objective:** Prepare a maintainable, professional open-source project.

**Requirements:**

- Clean obsolete code and release artifacts.
- Identify and resolve unnecessary legacy Python/Rust duplication.
- Remove obsolete branches and pull requests only after reviewing their relevance.
- Preserve useful history and existing functionality.
- Maintain `README.md`, installation guides, and architecture documentation.
- Document development, testing, release, and deployment workflows.
- Document permission profiles and security behavior.
- Document MCP tools and client integration.
- Provide contribution guidelines, licensing, and security reporting procedures.
- Ensure privacy policy and terms pages are available.
- Maintain `AGENTS.md` and `ROADMAP.md`.
- Remove private data, secrets, and infrastructure-specific assumptions.

**Acceptance:**

- A new developer can understand, build, test, deploy, and contribute to the project using repository documentation.

**Status (Phase 8 — Complete):**
- Pruned 65 confirmed closed-PR obsolete remote branches and closed superseded draft PR #153 (`docs/m1-hosted-legal-pages-draft`, replaced by approved live `/privacy` and `/terms` pages); preserved open reviewable PR #264 and full repository history.
- Clarified the canonical Rust Agent (`agent/rust/`) vs legacy Python reference/migration-fallback boundary in `docs/AGENT_ARCHITECTURE.md`.
- Reconciled `README.md`, `docs/README.md`, `AGENTS.md`, and `ROADMAP.md` to link self-hosting (`docs/SELF_HOSTING.md`), CI device matrix (`docs/CI_DEVICE_MATRIX.md`), security audit (`docs/SECURITY_AUDIT.md`), contribution/DCO (`CONTRIBUTING.md`), license (`LICENSE`), and vulnerability reporting (`SECURITY.md`).
- Added automated documentation and repository hygiene verification (`tests/test_phase8_docs_hygiene.py`); verified zero private data or secret leaks (`public_repo_check.py`, `secret_scan.py --history`).

---

### Phase 9 — Final E2E Acceptance, V1 Release & OpenAI Submission

**Objective:** Deliver a fully usable, independently verified Production release.

**Requirements:**

- New account registration and login.
- MCP connection and authorization.
- Multiple isolated user accounts.
- Fresh Linux and Windows enrollment.
- Real Windows interactive UAC approval.
- Default `FULL_CONTROL` authorization.
- Dynamic dashboard permission switching and permission denial tests.
- Agent updates and rollback.
- Device removal and credential revocation.
- Terminal, filesystem, Git, Docker, and service operations.
- Real desktop, keyboard, mouse, and clipboard testing on supported hardware.
- Standalone Browser.
- Inline cards, receipts, and execution timelines.
- Production stability and recovery.
- Self-hosted deployment.
- Mobile-responsive web interface.
- OpenAI submission requirements, demo account preparation, and a dedicated safe demonstration device or environment.
- Accurate public documentation and security disclosures.
- The owner will perform final independent device onboarding and usability tests. Do not claim V1 readiness solely because CI is green.
- After successful final acceptance: release V1, complete OpenAI submission, migrate remaining devices from Private as appropriate, back up and archive Private CommandCore, and decommission the obsolete Private backend without disrupting unrelated services.

**Status (Phase 9 — In Progress, `0.9.1` Pre-V1 Acceptance Release):**
- Unified visual design across all 6 live surfaces on `https://commandcore.app` (`/`, `/workspace/`, `/identity/login`, `/enroll/`, `/docs/`, `/privacy`, `/terms`) verified PASS in real browser across Light/Dark and Desktop/Mobile.
- Live Phase 9 testing caught and fixed the `rc9 → rc10` SemVer prerelease comparison defect (`commandcore#368`, `946e5e06b173`).
- Preparing `0.9.1` as the final pre-V1 acceptance release containing all native fixes (47/47 Rust agent tool parity, Linux `XAUTHORITY`/`XDG_RUNTIME_DIR` desktop discovery, and fixed `rc9 → rc10` SemVer upgrade ordering) for coordinated Menni signing, Netti deployment, and live owner E2E acceptance before cutting `1.0.0`.

---

### Phase 10 — Other MCP Platforms and Client Integrations

**Objective:** Make CommandCore a platform-independent AI infrastructure.

**Target clients:** ChatGPT, Claude custom connectors, Claude Code, Cursor, OpenCode, Antigravity, VS Code MCP integrations, and other standards-compliant MCP clients.

**Requirements:**

- Standard MCP compatibility.
- Supported authentication and remote connection methods.
- Tool discovery and invocation.
- Structured results and plain-text fallback.
- Graceful degradation when rich MCP UI is unsupported.
- Consistent permission enforcement across clients.
- Client-specific documentation.
- Avoid unnecessary dependencies on OpenAI-specific functionality.

**Acceptance:**

- Users can connect and operate their devices through multiple independent AI platforms.

---

### Phase 11 — Extended OS & Mobile Support

**Objective:** Expand CommandCore beyond initial Linux and Windows support.

**Target operating systems:**

- Ubuntu 22.04, 24.04, and 26.04; Debian, Fedora, Arch, Alpine, and Rocky Linux (`x86_64` and `arm64`).
- Windows 10, Windows 11, Windows Server 2022 and 2025 (`x86_64`, and `arm64` where feasible).
- macOS 15 and macOS 26 (Intel and Apple Silicon).
- Android, iOS, and iPadOS.

**Requirements:**

- Expand the native Rust agent architecture where appropriate.
- Provide platform-specific installation and update mechanisms.
- Respect OS sandboxing and legitimate platform permission restrictions.
- Document differences in supported capabilities; do not promise identical `FULL_CONTROL` semantics on restricted mobile operating systems.
- Add platform-specific automated and real-device tests.
- Maintain signed releases and secure onboarding.

**Acceptance:**

- Each supported platform has documented, tested functionality appropriate to its actual OS capabilities.

---

### Phase 12 — Granular Authorization System

**Objective:** Develop an advanced permission architecture beyond the initial three device profiles (following V1 release and platform expansion).

**Requirements:**

- Preserve `READ_ONLY`, `STANDARD`, and `FULL_CONTROL` presets.
- Add `CUSTOM` permission profiles.
- Define access per device, agent, MCP client, project, and operation.
- Support filesystem path restrictions, command and capability restrictions, temporary permissions with expiration, and explicit elevation/revocation.
- Provide detailed audit logs.
- Enforce permissions on the server, agent, and privileged helper using real OS-level sandboxing/isolation where appropriate (never UI-only settings).
- Design clear, usable permission management for ordinary users.

**Acceptance:**

- Users can grant precisely scoped capabilities to different AI agents without exposing unrelated devices, files, or system privileges.

## 4. Development Operating Rules

- Follow the roadmap sequentially.
- Perform targeted tests during each phase and reserve comprehensive E2E acceptance for Phase 9.
- Fix root causes rather than repeatedly applying superficial patches.
- Do not waste time repeating successful tests unless changes invalidate the results.
- Continue independently when no owner action is required; request owner involvement only for genuinely necessary operations (offline signing, local administrator approval, or physical hardware testing).
- Coordinate native release signing to avoid unnecessary repeated manual interventions; never silently overwrite an immutable signed release.
- Preserve current Production stability and never bypass security controls to accelerate development.
- Do not report unverified functionality as working; clearly distinguish implementation, CI verification, deployment, and real-world acceptance.
- Maintain current progress, blockers, technical debt, and deferred acceptance tests without silently changing established product requirements.

## 5. Non-Goals

CommandCore does not aim to become:

- An AI model provider.
- A hosted-only device cloud.
- A substitute for operating-system security boundaries.
- A shell blacklist marketed as a sandbox.
- A vendor-specific MCP fork.

- Phase 9 update (`0.9.2`): Fixed real Windows onboarding & FULL_CONTROL helper blocker (`unsigned-windows-native-candidate.yml` default features, unified SCM subcommand entrypoint, named-pipe concurrency headroom, ProgramData ACL/rollback/diagnostics, update-trust ordering, and integrated Workspace elevation/repair flow).
- Phase 9 update (`0.9.3`): Complete Windows & Linux revocation, single-instance lock, complete uninstall with UAC/sudo, clean re-enrollment after revocation, and Workspace lifecycle guidance.
