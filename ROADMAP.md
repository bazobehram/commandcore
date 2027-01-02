# CommandCore — Master Roadmap, Architecture and Development Mission

This file is the canonical roadmap and shared source of truth for all CommandCore contributors and development agents (including Gemini, ChatGPT, Codex, Claude Code, and Antigravity). Preserve its objectives, requirements, and acceptance criteria across phases; update status sections only with verified progress.

## 1. Product Vision

CommandCore is a general-purpose, cross-platform device management and AI execution infrastructure that allows users to connect their own computers, servers, and eventually mobile devices to AI agents through MCP.

> **Power management scope:** Native operating-system power settings remain the user's responsibility. The experimental dedicated Suspend/Wake-on-LAN feature is retired; preserve Agent reconnection and temporary active-task sleep protection without managing hardware wake or inactivity schedules.

It is not merely a remote terminal or coding assistant.

AI agents should be able to operate authorized devices, execute commands, manage files, develop software, control desktop applications and browsers installed on connected devices, manage containers and services, and perform complex autonomous workflows according to user-defined permissions.

> **Architectural Scope Decision (Pre-V1 Simplification):** CommandCore focuses on connecting AI agents to real computing environments rather than operating a general-purpose server-side Standalone Browser service. Standalone Browser is being completely retired while preserving native desktop control, control of browsers installed on connected devices, screenshots, keyboard, mouse, clipboard, Live Activity, execution timelines, compact inline terminal and operation cards, and human supervision controls.

CommandCore must support both:

- Managed cloud service at `https://commandcore.app`
- Open-source, independently self-hosted deployments

Both distributions must provide the same core capabilities and share the same codebase.

### Explicit one-operation administrator approval (disposable pilot)

Develop an independent owner-approved elevation flow without increasing a
device's standing Standard permission. See [temporary administrator approval](docs/TEMPORARY_ADMIN_APPROVAL.md). One product-wide approval contract will use separate
OS-native adapters and Device Lab acceptance gates; the current Linux pilot
remains disabled for every platform in production.
The isolated pilot includes exact-operation binding, a distinct requester and
approver, a bounded proposal queue and redacted lifecycle state, helper
signature and replay checks, a branded fixture preview and separate offline
Android signer source. No production enrollment, signed mobile distribution,
or real root acceptance is claimed. Treat protected signing, independent
OAuth/owner authentication, durable state, cancellation/revocation and
disposable-device acceptance as release gates.

A separate, disabled [app-free account consent candidate](docs/BROWSER_OWNER_CONSENT.md) reuses the existing first-party account session and legacy locally authorized helper. It does not replace independently keyed policy or claim verified human presence.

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

### Release Signing Architecture (Verified Automated Option 1A + Cold Offline Backup)

- **Active verified architecture:** Automated Ed25519 native release signing inside the private `bazobehram/commandcore-deploy` repository under a `main`-only protected GitHub Environment (`release-signing`), using the existing trusted release key (`fd9b6ad16fa3f19a8103fefe395fbff7b58119d4463db861b65e6edf81408e02`). Private signing material is never stored in the public repository, never exposed to internet-facing services, and never accessible to pull requests or ordinary CI jobs.
- **Provenance & verification gates:** Every native release passes online SLSA provenance verification (`verify-provenance`), isolated Ed25519 manifest signing (`sign-production`), and key-less independent verification (`independent-verify`) before emitting a Production-admissible `signed-native-distribution` artifact; Production independently re-verifies Ed25519 signatures and strict SemVer monotonicity against its root-owned public-key-only trust config before atomic activation.
- **Cold recovery backup:** The legacy offline signing workstation has been eliminated as an operational dependency and is retained strictly as a powered-off cold recovery backup.

### GitHub Repositories and Identity Policy

Canonical repositories:

- `bazobehram/commandcore` (application, agents, installers, web workspace, docs, CI)
- `bazobehram/commandcore-deploy` (release admission, verification, and deployment definitions)

Mandatory automated identity policy:

- All automated commits, pushes, pull requests, comments, reviews, merges, and branch operations must use **CommanderCore Bot** (`commandercore-bot[bot]`, `361857479+commandercore-bot[bot]@users.noreply.github.com`, with matching DCO `Signed-off-by`).
- Event-driven release and signing workflow dispatch from `bazobehram/commandcore` to `bazobehram/commandcore-deploy` must use the dedicated least-privilege **`commandcore-release-dispatch[bot]`** GitHub App (scoped strictly to `actions: write` + `metadata: read` on `bazobehram/commandcore-deploy` only, using short-lived installation tokens revoked immediately after each dispatch; never reusing `commandercore-bot` or any personal PAT).
- Production release intake on the managed host must use the strictly read-only **`commandcore-deploy-bot`** GitHub App.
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
- **Status:** `0.9.4` (`2b0b78035b59`, superseding `0.9.3`) deployed live on Production with automatically signed Linux (`x86_64`, `arm64`) and Windows (`x86_64`) distributions. Linux `0.9.2 → 0.9.3` upgrade, identity preservation, `check-identity`, and single-instance lock verified live; real Windows CI Cases 1–8 green.
- **Remaining:** Owner real Windows hardware acceptance covering fresh Workspace Add Device install, default `FULL_CONTROL` UAC approval, dynamic panel permission switching, permanent revocation clean stop (no reconnect loop), complete UAC uninstall, clean re-enrollment with a new `device_id`, single-instance stability (zero `"agent connection replaced"` loops), signed update/rollback, and native desktop/input operations.

### Track 2 — Complete Standalone Browser Retirement
- **Status:** Complete & verified live on Production (`#374` → `677d0b4d2d78`, GHCR `sha256:d77d0517...`). All 70+ Standalone Browser code/doc/asset/test files removed; all 4 host systemd units, 6 bind mounts, and 18 `COMMANDCORE_BROWSER_*` env vars archived and stripped from Production; `/api/browser/sessions` and `/browser/console/test` return `404`; landing page and Workspace updated; rollback verified ready.
- **Scope:** Completely remove Standalone Browser across `commandcore`, `commandcore-deploy`, and the managed Production host (not merely disabled by flag):
  - All 21 `browser_*.py` server modules, Standalone Browser MCP tools, routes, provisioning IPC/listeners, CDP/egress proxies, worker orchestrators/attestation/UDS relays.
  - Standalone Browser web assets (`browser-console.*`, `browser-live-v*.html`), Workspace Browser tab/signals/timers/API calls, legacy panel Browser UI, `COMMANDCORE_BROWSER_*` config, obsolete Browser tests/scripts/docs/README screenshots, and Production `cc-browser-v2-*` / `commandcore-public-browser-operator` units, mounts, and env vars (archiving host data first for rollback safety).
- **Preserve:** Native desktop control, control of browsers installed on connected devices, screenshots/keyboard/mouse/clipboard, Live Activity, execution timelines, compact inline terminal and operation cards, human approval controls, and read-only redaction compatibility for historical `browser.*` rows in existing databases.
- **Acceptance:** Deployed to Production with zero Standalone Browser services, mounts, tools, or UI tabs remaining; all shared desktop/activity/card capabilities verified working.

### Track 3 — Fully Automated CI/CD (Server-Only vs Native Release Paths)
- **Status:** **Complete & verified live end-to-end (`commandcore#375`–`#379`, `commandcore-deploy#109`–`#116`):**
  - Replaced PAT dispatch with `.github/workflows/release-dispatch.yml` + `scripts/dispatch_deploy_workflow.py` enforcing the dedicated least-privilege `commandcore-release-dispatch[bot]` App (`actions: write` on `bazobehram/commandcore-deploy` only, short-lived installation token revoked immediately).
  - **Live Proof 1 (Server-Only):** PR `#378` (`660a88295ae3`, `/healthz` `Cache-Control: no-store`) triggered **0 native builds** and **0 signing**; `commandcore-release-dispatch[bot]` automatically triggered `shared-release-request.yml` (`48739907242`); Production timer automatically promoted `660a88295ae3` in `9.49s` with zero manual commands (`rollback_ready: true`, live `Cache-Control: no-store` confirmed).
  - **Live Proof 2 (Native Release):** PR `#379` (`2b0b78035b59`, `0.9.4`) automatically built all 3 native targets + server image → `commandcore-release-dispatch[bot]` triggered both `shared-release-request.yml` (`48742834770`) and `sign-native-release.yml` (`48742839808`) → Production timer automatically promoted server (`9.2s`) and signed Linux/Windows `0.9.4` distributions (`3.61s`) with zero manual commands.
  - **Bot attribution audited:** All commits, PRs, workflow runs (including scheduled runs), and deployments attributed strictly to `commandercore-bot[bot]`, `commandcore-release-dispatch[bot]`, and read-only `commandcore-deploy-bot` (zero personal credentials or personal actors).
- **Scope:**
  - **Path A (Server, API, MCP, Workspace, Frontend, Public Site):** Merge to `main` → required CI → immutable GHCR image + provenance → fast automatic admission in `commandcore-deploy` → automatic Production deployment + health verification + rollback-on-failure, reusing existing compatible signed native agent releases with zero offline signing or manual terminal intervention.
  - **Docs-only fast path:** Non-runtime documentation changes do not trigger unnecessary native agent builds or container rebuilds (while published public-site changes do deploy automatically).
  - **Path B (Native Agent, Installers, Privileged Helpers, Signed Manifests):** Fail-closed path classification builds only affected native targets, enforces immutable SemVer bumps (never overwriting an existing signed release), verifies SLSA provenance, triggers automated secure signing, publishes verified feeds, and coordinates Production deployment.
- **Acceptance:** Demonstrated live through both a real eligible server-only PR deploying end-to-end with zero manual intervention and a subsequent native release using the automated signing architecture.

### Track 4 — Automated Secure Native Release Signing
- **Status:** **Complete & verified live (`commandcore-deploy#110`, `#113`–`#116`):**
  - Validated end-to-end with ephemeral test keys first (`run 48628315231`: `verify-provenance` → `sign-ephemeral-test` → `independent-verify` PASS, `sign-production` skipped, `test-signed-native-distribution` ignored by Production).
  - Owner approved and provisioned Option 1A (`release-signing` protected `main`-only environment in private `bazobehram/commandcore-deploy`, zero PR access, zero recurring manual approval).
  - Live production signing verified on `0.9.4` (`2b0b78035b59`, `run 48742839808`, `actor=commandcore-release-dispatch[bot]`): `verify-provenance` → `sign-production` → key-less `independent-verify` PASS; Production independently re-verified Ed25519 signatures against `fd9b6ad16fa3f19a` and atomically published all 8 Linux/Windows `0.9.4` endpoints (`HTTP 200`).
- **Scope:** Design, build, and validate an automated Ed25519 release signing architecture that preserves strict key isolation (never in public repo, never exposed to internet-facing services, never accessible to ordinary CI jobs or untrusted PRs), authenticates/authorizes signing requests, verifies source provenance and exact artifact digests/platform/arch/version, prevents replay and manifest substitution, independently verifies signed outputs, logs an auditable signing history, and supports backup, recovery, rotation, and compromise response.
- **Governance:** Validate end-to-end with isolated test keys first. Present concrete architecture options and obtain explicit owner decision/approval before any irreversible key migration, trust-root transition, or external paid service. Never silently copy or delete the existing offline private key.

### Track 5 — Elimination of Offline Signing Workstation Dependency
- **Status:** **Complete (Operational Dependency Eliminated):** Release `0.9.4` (`2b0b78035b59`) was built, SLSA-verified, Ed25519-signed, independently verified, published, and live-activated on Production completely hands-free while the offline signing workstation was confirmed powered off. The offline workstation is retained strictly as a powered-off cold recovery backup.
- **Acceptance:** The legacy offline signing workstation is retired from routine release operations only after the replacement has successfully signed, published, and deployed a real native release and key recovery has been verified.

### Track 6 — Production and Self-Hosted Parity
- **Status:** Verified PASS post-Browser-retirement on clean isolated Docker container built from `677d0b4d2d78` (`/healthz` `200`, unauth `/mcp` `401`, `/api/browser/*` `404`, 65 MCP tools with 0 `browser.*` tools, SQLite online backup `PRAGMA integrity_check=ok`, clean restart recovery).
- **Acceptance:** Clean isolated self-hosted Docker deployment tested end-to-end without Standalone Browser infrastructure, verifying independent domains, TLS, OAuth/MCP, device enrollment, local release trust configuration, backup/restore, and identical security boundaries.

### Track 7 — Comprehensive Repository and Documentation Cleanup
- **Status:** Complete across `commandcore` and `commandcore-deploy` (`README.md`, `ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/SELF_HOSTING.md`, `docs/SECURITY_AUDIT.md`, `docs/AUTOMATED_RELEASE_SIGNING.md`, `docs/PUBLIC_PROMOTION_RUNBOOK.md`).
- **Scope:** Reconcile `ROADMAP.md`, `AGENTS.md`, `README.md`, architecture, installation, self-hosting, CI/CD, signing, security model, MCP tool inventory, client guides, platform support, contributing guidelines, troubleshooting/runbooks, and public website copy across both `commandcore` and `commandcore-deploy` so all docs match the verified post-simplification implementation with zero obsolete Browser claims or contradictory statements.

### Track 8 — Final E2E Acceptance and Safe Private Backend Retirement
- **Status:** Held pending Track 1 owner real Windows hardware acceptance (Tracks 2–7 complete and verified live; Private reference backend remains operational and untouched).
- **Scope:** Full behavioral verification (Linux & Windows CI, Device Lab compatibility, two-account isolation, MCP auth, enrollment/revocation/re-enrollment, signed update & rollback, automated deployment & rollback, clean self-hosted test, Workspace desktop/mobile visual review, confirmation that Standalone Browser is gone and native desktop + Live Activity work).
- **Private Retirement:** Only after owner acceptance and verified migration of all devices/integrations, securely back up Private databases and config, verify restorability, and decommission obsolete Private containers/routes without affecting development checkouts, the host's Production agent, or unrelated services.

### Track 9 — V1 (`1.0.0`) Publication and OpenAI Submission
- **Status:** Held until Track 8 passes.
- **Scope:** Cut signed V1 (`1.0.0`) release, verify public legal/security disclosures and demo review environment, and complete OpenAI submission.

#### Pre-V1 ChatGPT directory release (0.9.6-3, 2026-12-31)
- **Package review:** Approved and published on 2026-12-31. This is the approved pre-V1 directory package, not an acceptance claim for CommandCore 1.0.
- **Production evidence:** Backend 0.9.6 build `73246c3` healthy. Published Linux and Windows installer hashes matched their signed manifests; 10 Ed25519 manifests and 123 listed distribution artifacts verified. Unauthenticated MCP discovery was denied; an authorized Linux client obtained effective FULL_CONTROL.
- **MCP scan:** Initial scan flagged external-world annotations on `mouse.click` and `keyboard.keypress`, and additional review for `agents.deliver`. PR #445 corrected the metadata without changing local approval gates or OAuth/device permissions. Production build `0433f39` passed a fresh scan with no findings and the package was published. An existing owner installed the public plugin, listed devices and read system information successfully; independent clean-account acceptance remains open.
- **Acceptance still open:** Current real Windows evidence is for STANDARD; Windows FULL_CONTROL, panel grant switching, and final independent production and two-account acceptance must remain tracked.
- **Release sequence:** For backend-only fixes, use a focused branch, CI and verified deployment; rescan the approved MCP connection for tool-contract changes. For plugin package changes, submit the new package version for review before publication. Preserve the immutable native release and the approved package identity. Monitor health, error rates and onboarding through the published client; reserve a separately configured development connection for staged acceptance.
- **Post-publication hardening (candidate):** Count rejected MCP resources/tools and streaming tool errors consistently, validate malformed resource URIs, and preserve modern server-info metadata in streamed error results. Regression tests exercise both protocol paths. No scope, tool schema, connector identity, native release or deployment configuration changes.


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
