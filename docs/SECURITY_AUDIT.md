# CommandCore Security Audit Report (Phase 7)

This report documents the Phase 7 pre-V1 security audit across the CommandCore backend, authentication lifecycle, device/helper authorization boundaries, standalone Browser isolation, container packaging, supply-chain verification, and GitHub bot/deployment identity controls.

## 1. Audited Controls & Verification Summary

| Domain | Controls Verified | Automated Verification |
| --- | --- | --- |
| **Multi-Tenant Isolation & IDOR** | Two isolated accounts (`owner-alpha`, `owner-beta`) tested across 27 REST routes (`/api/devices/*`, `/api/fleet-rollouts/*`, `/api/jobs/*`, `/api/enrollment-tokens/*`, `/api/audit`, `/api/managed-devices/*`) and MCP `devices.select`. All cross-account access returns `404` / error without mutating target state. | `tests/test_phase7_security_audit.py`, `tests/test_oauth_signed_two_user_mcp.py`, `tests/test_browser_viewer_two_account.py`, `tests/test_job_cancellation.py` |
| **Authentication & Session Security** | Better Auth / panel cookie (`HttpOnly`, `SameSite=Strict`, HMAC-SHA256 signed with dedicated secret, 15-minute idle session model) kept distinct from MCP OAuth 2.1/OIDC resource server (`PyJWKClient`, issuer/audience/expiry validation, RFC 9728 `WWW-Authenticate`). Tampered/expired cookies return `401`; cross-origin cookie mutations & login CSRF return `403`. | `tests/test_phase7_security_audit.py`, `tests/test_security_sessions.py`, `tests/test_oauth_and_grants.py`, `tests/test_panel_full_oauth_login.py` |
| **Token Expiry, Revocation & Replay** | One-time enrollment tokens fail closed on replay (`401`). WebSocket `/agent` enforces constant-time token hash comparison, fresh 32-byte cryptographic challenge nonce signed by the device Ed25519 key, invalid-signature disconnect (`4401`), and revoked-device rejection (`4403`). | `tests/test_phase7_security_audit.py`, `tests/device_matrix_runner.py`, `tests/test_enrollment_v1.py` |
| **Permission & Privilege Boundaries** | Server-side, agent-side, and local policy ceiling enforcement (`effective = min(device_profile, grant_profile, oauth_scope, local_ceiling)`). `READ_ONLY` denies `shell.exec`/writes; `STANDARD` denies Docker, services, power, and agent updates; delegated grantees cannot escalate grants or device profiles. | `tests/test_phase7_security_audit.py`, `tests/test_permissions.py`, `tests/test_local_permission_ceiling.py` |
| **Browser Isolation & SSRF** | Fail-closed HTTPS-only CONNECT egress proxy (`browser_egress.py`) blocks loopback (`127.0.0.1`, `::1`, `localhost`), cloud metadata (`169.254.169.254`), RFC1918 private networks, IPv6-mapped IPv4, `.internal`/`.local` suffixes, DNS rebinding to non-global IPs, credentials in authority, and non-443 ports. | `tests/test_phase7_security_audit.py`, `tests/test_browser_security_boundaries.py`, `tests/test_browser_auth_hardening.py` |
| **Rate Limiting & Abuse Prevention** | Sliding-window per-peer rate limiting returning HTTP `429` + `Retry-After: 60` enforced across enrollment onboarding routes, `POST /api/session`, and `POST /api/agent/enroll`. | `tests/test_phase7_security_audit.py`, `tests/test_enrollment_v1.py` |
| **Audit Logging & Redaction** | All sensitive keys (`password`, `token`, `secret`, `authorization`, `cookie`, `credential`) and command/file/env contents are redacted/summarized before persistence in `audit_events`. | `tests/test_phase7_security_audit.py`, `tests/test_audit_redaction.py` |
| **Container & Network Security** | `Dockerfile` pins base image by SHA-256 digest, installs dependencies with `--require-hashes --no-deps`, and runs as non-root `commandcore` (`uid 10001`). `docker-compose.yml` binds loopback `127.0.0.1:8787`, sets `no-new-privileges:true`, and drops all Linux capabilities (`cap_drop: [ALL]`). | `tests/test_phase7_security_audit.py`, `tests/test_self_hosted_distribution.py` |
| **Supply-Chain, Secrets & Dependencies** | GitHub Actions pinned to immutable 40-char commit SHAs (`scripts/check_workflow_action_pins.py`), full git history secret scan (`scripts/secret_scan.py --history` = 0 findings), `pip-audit -r requirements-server.lock` = 0 known advisories, `cargo audit --file agent/rust/Cargo.lock` = 0 known advisories, offline Ed25519 release signing + SLSA provenance attestation verification. | `.github/workflows/ci.yml` (`security` job), `.github/workflows/repository-policy.yml` |
| **Bot & Deployment Identity Security** | Root-owned GitHub App wrapper (`commandercore-bot[bot]`) drops privileges to read caller checkouts and never exposes private keys; Production deployment uses dedicated `commandcore-deploy-bot` with immutable image digests, rollback-compatible migration checks, online SQLite backups, and atomic rollback. | Live CI/CD + Netti deployment wrapper verification |

## 2. Findings Remediated During Phase 7

1. **Medium — Missing rate limits on `POST /api/session` and `POST /api/agent/enroll`:**
   - *Fix:* Added per-peer sliding-window rate limits via `EnrollmentService.rate_limit` (`20/min` on `/api/session`, `30/min` on `/api/agent/enroll`), returning HTTP `429` with `Retry-After: 60`.
2. **Medium — Cross-origin login CSRF exposure on `POST /api/session`:**
   - *Fix:* Enforced `_same_origin(request)` whenever a request supplies an `Origin` header or cross-site `Sec-Fetch-Site` header on `POST /api/session`, returning HTTP `403` before verifying credentials or setting the session cookie while preserving non-browser CLI clients that omit `Origin`.

## 3. Release-Blocking Defects & Deferred Live Acceptance

- **Unresolved Critical / High Defects:** `0`
- **Deferred to Phase 9 Live Multi-Account Acceptance:**
  - Two-account live Production walkthrough on `https://commandcore.app` (Better Auth registration/sign-in, idle session expiry, cross-account MCP isolation, and real Windows interactive UAC enrollment).
