# Changelog

This file records notable CommandCore changes. Server, native Agent, installer,
and Browser UI versions can differ; consult [VERSION](VERSION) and the
[platform support matrix](docs/PLATFORM_SUPPORT.md) for the source candidate
and current support boundaries.

## Browser UI 0.12.0 build 18

- One compact task card per workflow, inline live previews, natural height,
  responsive Browser controls, zoom, freshness, and readable operation status.
- Public search, page-scoped expiring link references, and GET-only Back/Forward.
  Ordinary result links with tracking handlers stay discoverable; following their
  validated address never executes those handlers. Shared hit testing recognizes
  visible portions of overlapping search results and display:contents layouts.
- Durable conversation tags across service restarts; ephemeral viewer capabilities.
- Quiet completed/saved cards with bounded display state; explicit live recovery.
- Private-control console assets included in wheels; legacy resources share the
  reviewed unified widget. Private conversation keys excluded from releases.
- Memory-only auxiliary task history on non-POSIX server runtimes, preserving
  Windows Agent acceptance without storing private tags in files with unverified ACLs.
- Rust TLS locks updated to rustls-webpki 0.103.16 and webpki-roots 1.0.10
  for RUSTSEC-2026-0382 and RUSTSEC-2026-0381. Installed native Agents still
  require a separately verified signed update.
- Offline adversarial network/proof tests and Chromium UI regression CI.

This is a Browser/server source candidate. Agent package versions and platform
support levels remain independent. See docs/BROWSER.md for supported flows and
remaining release gates.


The 0.9 release-candidate lineage includes historical private milestones.
Dated entries below describe the state *at that time*, not every feature now
available in the repository.

## 0.9.8 — administrator approval readiness

- Publish updated native Agent candidates with explicit helper authorization capability reporting.
- The optional account-session one-operation consent path remains disabled by default; it does not change standing FULL_CONTROL or READ_ONLY permissions. Real owner-session and signed-device acceptance remain release gates for enabling it.
- Existing signed versions remain available for rollback.

## 0.9.7 — lifecycle fixes

- Linux complete uninstall reports partial cleanup as a failure instead of claiming success when administrator cleanup fails.
- Android stops retrying after authoritative confirmation that its enrolled identity was revoked; transient disconnects still retry.
- Device Lab verifies permission changes, revocation and reinstall across selected Linux, Windows, macOS and Android targets. Physical Windows desktop and Android ARM64 acceptance remain separate. macOS FULL_CONTROL is not implemented.
- No protocol or database migration changes are required by these fixes. Existing signed versions remain available for normal rollback. Android APK publication and native Linux/Windows signing are separate release gates.

## Unreleased

### Documentation and security

- Added a README product walkthrough using privacy-cropped captures from a
  real CommandCore demonstration and an animated, accessible architecture graphic.
- Updated the server dependency lock for `opentelemetry-api` 1.45.2 and the
  Rust Agent lock for patched `quinn-proto`, `quinn-udp`, `rustix`, and `tokio`.
- Distinguished active operator/contributor documentation from dated pre-publication
  reviews and unapproved drafts.

### Changed

- Prepared the repository for public free-software development under
  AGPL-3.0-or-later.
- Removed private deployment branding and environment-specific artifacts from the
  public source tree.
- Added contributor governance, DCO sign-off, pull-request policy, CODEOWNERS,
  issue forms, dependency automation, and public-repository policy checks.
- Reworked public documentation around generic self-hosting and provider-neutral
  OAuth/OIDC.
- Added factual CommandCore/Desktop Commander selection guidance.
- Updated client guides to separate protocol compatibility from live acceptance.

## 0.9.0-rc7 - 2026-10-05

### Added

- Native Linux Rust Agent for x86_64 and ARM64 release-candidate operation.
- Agent-initiated enrollment with locally generated Ed25519 identity.
- Outbound authenticated WebSocket transport with reconnect and heartbeat.
- MCP device discovery/selection and multi-device routing.
- Filesystem, shell, process, system, transfer, and Git capabilities.
- OAuth-protected MCP resource server with per-account device grants.
- READ_ONLY, STANDARD, and explicit local FULL_CONTROL permission model.
- Privilege-separated Linux helper for privileged operations.
- Managed long-running jobs with bounded output and reconnect-aware supervision.
- Device key rotation.
- Signed Agent manifests, versioned installation, health validation, and rollback.
- Fleet/canary rollout primitives.
- Operator panel, enrollment review, audit/activity views, and grant management.
- Signed Linux installer lifecycle for supported candidate architectures.
- Experimental desktop capability surface with runtime capability detection.

### Security

- Effective authority is the intersection of OAuth scope, explicit device grant,
  server profile, and device-local ceiling.
- Enrollment does not implicitly grant operation access.
- The network-facing Agent remains unprivileged by default.
- Release-signing private keys are outside the control-plane trust boundary.
- Sensitive operation/audit fields are redacted.
- Public source and history secret scanning are CI gates.
- Dependency auditing and committed application SBOMs are part of release
  engineering.

### Known limits

- Windows remains a preview rather than a stable supported release.
- macOS Agent support is planned.
- Interactive desktop control is experimental.
- At this 2026-10-05 release-candidate milestone, managed Browser support had
  not yet been delivered. A later, optional Linux managed Browser exists in the
  source, but remains operator-provisioned and subject to separate isolation
  requirements; see Managed Browser (retired pre-V1).
- A public 1.0 compatibility promise has not yet been declared.

## Engineering lineage

The current architecture evolved through earlier private milestones that added,
in order: the first MCP-to-Agent vertical slice, operator hardening, Linux
privilege separation, OAuth/device grants, key rotation and signed updates,
health-gated rollback, fleet rollout, and the native Rust Agent.

Those milestones are intentionally not published as operational release notes
because they contained environment-specific evidence and were not public
releases.
