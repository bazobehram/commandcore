# CommandCore — Master Roadmap, Architecture and Development Mission

This file is the canonical roadmap and shared source of truth for all CommandCore contributors and development agents (including Gemini, ChatGPT, Codex, Claude Code, and Antigravity). Preserve its objectives, requirements, and acceptance criteria across phases; update status sections only with verified progress.

## 1. Product Vision

CommandCore is a general-purpose, cross-platform device management and AI execution infrastructure that allows users to connect their own computers, servers, and eventually mobile devices to AI agents through MCP.

It is not merely a remote terminal or coding assistant.

AI agents should be able to operate authorized devices, execute commands, manage files, develop software, control desktop applications and browsers installed on connected devices, manage containers and services, and perform complex autonomous workflows according to user-defined permissions.

> **Architectural Scope Decision (Pre-V1 Simplification):** CommandCore focuses on connecting AI agents to real computing environments rather than operating a general-purpose server-side Standalone Browser service. Standalone Browser is being completely retired while preserving native desktop control, control of browsers installed on connected devices, screenshots, keyboard, mouse, clipboard, Live Activity, execution timelines, compact inline terminal and operation cards, and human supervision controls.

CommandCore must support both:

- Managed cloud service at `https://commandcore.app`
- Open-source, independently self-hosted deployments

Both distributions must provide the same core capabilities and share the same codebase.

## 2. Target Infrastructure and Architecture

### Primary Development Environment

- Primary development, local build, and test environment with canonical working checkouts and independent Device Lab worktrees.
- Temporarily hosts the legacy Private reference instance used during migration.
- Private reference infrastructure will be securely backed up, archived, and decommissioned only after Production passes final pre-V1 acceptance and owner migration completes.
- Preserve unrelated host services.

### Managed Production Host (`https://commandcore.app`)

- Sole managed Production backend operating independently of the development environment.
- Canonical public website (`https://commandcore.app`), Workspace (`https://commandcore.app/workspace/`), custom Better Auth login, and MCP endpoint (`https://commandcore.app/mcp`).
- GitHub-based verified admission, provenance checks, and fully automated deployment pipeline with backups, migration checks, health verification, and rollback.
- No Standalone Browser runtime services or mounts.
- No development workloads or permanent runtime dependencies on the development environment.

### Release Signing Architecture (Transitioning from Offline Workstation to Automated Secure Signing)

- **Current verified baseline:** Isolated offline Ed25519 signing environment using the existing trusted release signing key (`fd9b6ad16fa3f19a8103fefe395fbff7b58119d4463db861b65e6edf81408e02`).
- **Pre-V1 target:** Secure automated native release signing architecture that eliminates routine manual workstation sign-in while preserving strict key isolation (never exposing private signing material to internet-facing services, public repositories, ordinary CI jobs, or untrusted pull requests), artifact/provenance binding, independent verification, auditable history, and recovery/rotation controls.
- Any irreversible key migration, trust-root transition, external paid service, or major change in signing-key isolation requires explicit owner decision and approval after end-to-end validation with isolated test keys.
- The legacy offline signing workstation is retired only after the replacement has successfully signed, published, and deployed a real release and recovery has been verified.

### GitHub Repositories and Identity Policy

Canonical repositories:

- `bazobehram/commandcore` (application, agents, installers, web workspace, docs, CI)
- `bazobehram/commandcore-deploy` (release admission, verification, and deployment definitions)

Mandatory automated identity policy:

- All automated commits, pushes, pull requests, comments, reviews, merges, and branch operations must use **CommanderCore Bot** (`commandercore-bot[bot]`, `361857479+commandercore-bot[bot]@users.noreply.github.com`, with matching DCO `Signed-off-by`).
- Production deployment operations must use **`commandcore-deploy-bot`**.
- The repository owner's personal GitHub account is strictly read-only for automated operations.
- Never fall back to personal credentials if bot authentication fails, and never include personal identity in generated logs, documentation, fixtures, commit trailers, or published artifacts.

## 3. Historical Completed Phases (Phases 1–8 Baseline)

The following engineering phases were implemented, CI-verified, and merged onto `main` as the foundation for V1:

- **Phase 1 — Initial Development & CI/CD Foundation (Operational baseline):** Established isolated PR workflow, GHCR immutable image publishing, signed Workspace artifact binding, GitHub SLSA attestations, verified release admission (`commandcore-deploy`), least-privilege root deployment wrapper with DB backups, migration compatibility checks, 7-point runtime verification, and rollback. Demonstrated live unattended promotion on Production (`485ebcabcf` → `74f963dc0a64`, `24068654b665` `0.9.3`). *Remaining pre-V1 enhancement: eliminate manual admission dispatch/overlays and separate server-only vs native release paths (see Pre-V1 Track 3).*
- **Phase 2 — Linux & Windows Device Management (Implemented through `0.9.3`, awaiting final real Windows acceptance):** Built unified Better Auth login, single-command signed Linux (`x86_64`, `arm64`) and Windows (`x86_64`) onboarding, default `FULL_CONTROL` with explicit local administrator/UAC consent, dynamic panel permission switching (`READ_ONLY`, `STANDARD`, `FULL_CONTROL`), signed SemVer updates (`rc9 → rc10 → 0.9.1 → 0.9.2 → 0.9.3`) preserving device identity, Windows `LocalSystem` privileged helper SCM lifecycle + ProgramData ACL hardening + rollback diagnostics (`0.9.2`), and permanent revocation detection, single-instance lock (`agent.lock`), complete UAC/sudo uninstall, and clean re-enrollment (`0.9.3`). Verified live on Linux `x86_64` and `arm64` hosts and in real Windows CI (`windows-core-candidate` Cases 1–8). *Real Windows hardware acceptance for `0.9.3` revocation/uninstall/re-enrollment remains open (see Pre-V1 Track 1).*
- **Phase 3 — Feature Parity (Rust Agent & MCP UI Complete; Standalone Browser Retired):** Achieved 47/47 Rust agent tool parity with Linux `XAUTHORITY`/`XDG_RUNTIME_DIR` desktop discovery, native desktop/screen/keyboard/mouse/clipboard tools, compact inline operation receipts (`operation-receipt-v2.html`), `execution.timeline` / `execution.timeline.watch`, and Live Activity with Stop/Resume/Take Control. *Standalone Browser parity is superseded by the architectural decision to completely retire Standalone Browser (see Pre-V1 Track 2).*
- **Phase 4 — UI/UX Polish & Unified Design (Implemented & Live):** Unified public landing page (`/`), Better Auth login (`/identity/login`), enrollment (`/enroll/`), docs (`/docs/`), legal pages (`/privacy`, `/terms`), and Angular Workspace (`/workspace/`) with Light/Dark themes, desktop/mobile responsive layouts, Live Activity running-operation Stop button, `⌘K` command palette, Update pill, and inline Uninstall/Re-enrollment + Access repair guidance. Verified live in browser across all 6 surfaces (`1f4b49e`, `946e5e0`).
- **Phase 5 — Open Source & Self-Hosted Distribution (Engineering Complete; Re-verify Post-Browser-Retirement):** Hardened `docker-compose.yml` (`127.0.0.1` loopback bind, `no-new-privileges`, `cap_drop: [ALL]`), Caddy/Nginx TLS templates (`docs/self-hosting/`), `docs/SELF_HOSTING.md`, online SQLite backup/restore verification. *Must be re-verified cleanly after Standalone Browser removal (see Pre-V1 Track 6).*
- **Phase 6 — CI Test Matrix & On-Demand Test Devices (Engineering Complete; Device Lab Active on Separate Worktree):** Cross-platform `.github/workflows/ci-device-matrix.yml` (`linux-x86_64`, `linux-arm64`, `windows-x64`) and guarded `.github/workflows/launch-test-device.yml` (`test-device-sandbox`, bounded duration, Production blocklist, guaranteed revocation/cleanup). Independent Device Lab work continues on its own worktree without disruption.
- **Phase 7 — Comprehensive Security Audit (Engineering Complete; Re-verify Post-Simplification):** Added `POST /api/session` & `POST /api/agent/enroll` rate limiting + CSRF checks, 27-endpoint two-account IDOR & isolation suite (`tests/test_phase7_security_audit.py`), `secret_scan.py --history`, `pip-audit`, `cargo audit`, and `docs/SECURITY_AUDIT.md`. *Live two-account acceptance & post-Browser-retirement verification remain part of Pre-V1 Track 8.*
- **Phase 8 — Repository Hygiene & Documentation (Baseline Complete; Full Post-Simplification Refresh in Pre-V1 Track 7):** Pruned 65 obsolete merged branches, clarified canonical Rust Agent vs legacy Python fallback, reconciled core docs, and added `tests/test_phase8_docs_hygiene.py`.

## 4. Revised Pre-V1 Delivery Plan (Canonical Workstreams)

All remaining pre-V1 work is organized into nine sequential, verifiable tracks. V1 (`1.0.0`) is blocked until all mandatory acceptance criteria are supported by actual behavioral test evidence.

### Track 1 — Real Device Lifecycle Acceptance
- **Status:** `0.9.3` (`24068654b665`) deployed live on Production with signed Linux (`x86_64`, `arm64`) and Windows (`x86_64`) distributions. Linux `0.9.2 → 0.9.3` upgrade, identity preservation, `check-identity`, and single-instance lock verified live. Real Windows CI Cases 1–8 green.
- **Remaining:** Owner real Windows hardware acceptance covering fresh Workspace Add Device install, default `FULL_CONTROL` UAC approval, dynamic panel permission switching, permanent revocation clean stop (no reconnect loop), complete UAC uninstall, clean re-enrollment with a new `device_id`, single-instance stability (zero `"agent connection replaced"` loops), signed update/rollback, and native desktop/input operations.

### Track 2 — Complete Standalone Browser Retirement
- **Status:** Complete & verified live on Production (`#374` → `677d0b4d2d78`, GHCR `sha256:d77d0517...`). All 70+ Standalone Browser code/doc/asset/test files removed; all 4 host systemd units, 6 bind mounts, and 18 `COMMANDCORE_BROWSER_*` env vars archived and stripped from Production; `/api/browser/sessions` and `/browser/console/test` return `404`; landing page and Workspace updated; rollback verified ready.
- **Scope:** Completely remove Standalone Browser across `commandcore`, `commandcore-deploy`, and the managed Production host (not merely disabled by flag):
  - All 21 `browser_*.py` server modules, Standalone Browser MCP tools, routes, provisioning IPC/listeners, CDP/egress proxies, worker orchestrators/attestation/UDS relays.
  - Standalone Browser web assets (`browser-console.*`, `browser-live-v*.html`), Workspace Browser tab/signals/timers/API calls, legacy panel Browser UI, `COMMANDCORE_BROWSER_*` config, obsolete Browser tests/scripts/docs/README screenshots, and Production `cc-browser-v2-*` / `commandcore-public-browser-operator` units, mounts, and env vars (archiving host data first for rollback safety).
- **Preserve:** Native desktop control, control of browsers installed on connected devices, screenshots/keyboard/mouse/clipboard, Live Activity, execution timelines, compact inline terminal and operation cards, human approval controls, and read-only redaction compatibility for historical `browser.*` rows in existing databases.
- **Acceptance:** Deployed to Production with zero Standalone Browser services, mounts, tools, or UI tabs remaining; all shared desktop/activity/card capabilities verified working.

### Track 3 — Fully Automated CI/CD (Server-Only vs Native Release Paths)
- **Status:** Implemented & server-only path verified live (`commandcore-deploy#109`, `#111`, `commandcore#374` `677d0b4d2d78` promoted on Production in 9.08s with zero Menni signing and all 8 signed `0.9.3` feeds preserved; fail-closed `scripts/classify_release_change.py`, non-runtime docs `paths-ignore`, and event-driven `repository_dispatch` hook in `ghcr-publish.yml`). Remaining: live native release proof once Track 4 trust root is approved.
- **Scope:**
  - **Path A (Server, API, MCP, Workspace, Frontend, Public Site):** Merge to `main` → required CI → immutable GHCR image + provenance → fast automatic admission in `commandcore-deploy` → automatic Production deployment + health verification + rollback-on-failure, reusing existing compatible signed native agent releases with zero offline signing or manual terminal intervention.
  - **Docs-only fast path:** Non-runtime documentation changes do not trigger unnecessary native agent builds or container rebuilds (while published public-site changes do deploy automatically).
  - **Path B (Native Agent, Installers, Privileged Helpers, Signed Manifests):** Fail-closed path classification builds only affected native targets, enforces immutable SemVer bumps (never overwriting an existing signed release), verifies SLSA provenance, triggers automated secure signing, publishes verified feeds, and coordinates Production deployment.
- **Acceptance:** Demonstrated live through both a real eligible server-only PR deploying end-to-end with zero manual intervention and a subsequent native release using the automated signing architecture.

### Track 4 — Automated Secure Native Release Signing
- **Status:** Implemented & validated with isolated ephemeral test keys (`commandcore-deploy#110` → `f780342c77c1`: `scripts/automated_native_signer.py`, `.github/workflows/sign-native-release.yml`, `tests/test_automated_native_signer.py`, `docs/AUTOMATED_RELEASE_SIGNING.md`). Awaiting owner decision on production signing trust root before key activation; existing offline signing key untouched.
- **Scope:** Design, build, and validate an automated Ed25519 release signing architecture that preserves strict key isolation (never in public repo, never exposed to internet-facing services, never accessible to ordinary CI jobs or untrusted PRs), authenticates/authorizes signing requests, verifies source provenance and exact artifact digests/platform/arch/version, prevents replay and manifest substitution, independently verifies signed outputs, logs an auditable signing history, and supports backup, recovery, rotation, and compromise response.
- **Governance:** Validate end-to-end with isolated test keys first. Present concrete architecture options and obtain explicit owner decision/approval before any irreversible key migration, trust-root transition, or external paid service. Never silently copy or delete the existing offline private key.

### Track 5 — Elimination of Offline Signing Workstation Dependency
- **Status:** Held pending Track 4 validation and owner approval.
- **Acceptance:** The legacy offline signing workstation is retired from routine release operations only after the replacement has successfully signed, published, and deployed a real native release and key recovery has been verified.

### Track 6 — Production and Self-Hosted Parity
- **Status:** Verified PASS post-Browser-retirement on clean isolated Docker container built from `677d0b4d2d78` (`/healthz` `200`, unauth `/mcp` `401`, `/api/browser/*` `404`, 65 MCP tools with 0 `browser.*` tools, SQLite online backup `PRAGMA integrity_check=ok`, clean restart recovery).
- **Acceptance:** Clean isolated self-hosted Docker deployment tested end-to-end without Standalone Browser infrastructure, verifying independent domains, TLS, OAuth/MCP, device enrollment, local release trust configuration, backup/restore, and identical security boundaries.

### Track 7 — Comprehensive Repository and Documentation Cleanup
- **Status:** Complete across `commandcore` and `commandcore-deploy` (`README.md`, `ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/SELF_HOSTING.md`, `docs/SECURITY_AUDIT.md`, `docs/AUTOMATED_RELEASE_SIGNING.md`, `docs/PUBLIC_PROMOTION_RUNBOOK.md`).
- **Scope:** Reconcile `ROADMAP.md`, `AGENTS.md`, `README.md`, architecture, installation, self-hosting, CI/CD, signing, security model, MCP tool inventory, client guides, platform support, contributing guidelines, troubleshooting/runbooks, and public website copy across both `commandcore` and `commandcore-deploy` so all docs match the verified post-simplification implementation with zero obsolete Browser claims or contradictory statements.

### Track 8 — Final E2E Acceptance and Safe Private Backend Retirement
- **Status:** Held until Tracks 1–7 pass.
- **Scope:** Full behavioral verification (Linux & Windows CI, Device Lab compatibility, two-account isolation, MCP auth, enrollment/revocation/re-enrollment, signed update & rollback, automated deployment & rollback, clean self-hosted test, Workspace desktop/mobile visual review, confirmation that Standalone Browser is gone and native desktop + Live Activity work).
- **Private Retirement:** Only after owner acceptance and verified migration of all devices/integrations, securely back up Private databases and config, verify restorability, and decommission obsolete Private containers/routes without affecting development checkouts, the host's Production agent, or unrelated services.

### Track 9 — V1 (`1.0.0`) Publication and OpenAI Submission
- **Status:** Held until Track 8 passes.
- **Scope:** Cut signed V1 (`1.0.0`) release, verify public legal/security disclosures and demo review environment, and complete OpenAI submission.

## 5. Post-V1 Roadmap

### Phase 10 — Other MCP Platforms and Client Integrations
- **Target clients:** ChatGPT, Claude custom connectors, Claude Code, Cursor, OpenCode, Antigravity, VS Code MCP integrations, and other standards-compliant MCP clients.
- **Requirements:** Standard MCP compatibility, supported remote auth, tool discovery/invocation, structured results with plain-text fallback when rich MCP UI is unsupported, consistent permission enforcement, client-specific documentation, zero OpenAI-only coupling.

### Phase 11 — Extended OS & Mobile Support
- **Target platforms:** Ubuntu 22.04/24.04/26.04, Debian, Fedora, Arch, Alpine, Rocky Linux (`x86_64`, `arm64`); Windows 10/11 & Server 2022/2025 (`x86_64`, `arm64` where feasible); macOS 15 & 26 (Intel & Apple Silicon); Android, iOS, and iPadOS.
- **Requirements:** Expand native Rust agent where appropriate, respect OS sandboxing and legitimate platform boundaries without overpromising identical `FULL_CONTROL` semantics on restricted mobile OSes, maintain signed releases and automated/real-device tests.

### Phase 12 — Granular Authorization System & Device Lab Expansion
- **Requirements:** Preserve `READ_ONLY`, `STANDARD`, and `FULL_CONTROL` presets while adding `CUSTOM` profiles scoped per device, agent, MCP client, project, and operation (filesystem path limits, command/capability restrictions, time-bounded grants, detailed audit logs, real OS-level enforcement — never UI-only settings). Continue expanding the independent Device Lab infrastructure.

## 6. Development Operating Rules

- Work through the revised roadmap systematically; preserve completed work, historical evidence, and independent worktrees (including the Device Lab worktree).
- Fix root causes rather than applying superficial patches or weakening security controls to make automation appear green.
- Use `commandercore-bot[bot]` exclusively for automated GitHub mutations and `commandcore-deploy-bot` for Production deployment; never fall back to personal credentials.
- Never silently overwrite an existing immutable signed release.
- Distinguish clearly between implementation, CI verification, automated deployment, and real-world hardware acceptance.
- Request owner involvement only when genuinely necessary (irreversible signing-key decisions, external expenditure, physical device access, or final user acceptance).

## 7. Non-Goals

CommandCore does not aim to become:

- An AI model provider.
- A general-purpose hosted browser farm (Standalone Browser is retired in favor of operating real user-authorized devices).
- A hosted-only device cloud.
- A substitute for operating-system security boundaries.
- A shell blacklist marketed as a sandbox.
- A vendor-specific MCP fork.
