# Approve an administrator action from your phone

Status: **disposable pilot, not a released product or production permission change**.

## Product permission model

Ordinary FULL_CONTROL remains an explicit account grant constrained by the
locally installed, authorized privileged helper and the current local ceiling.
The normal route needs no additional per-operation owner signature unless an
independent owner-authorization policy has explicitly been configured locally.
The Agent itself need not run as root. Missing helpers, revoked permissions,
or lower local ceilings must fail closed; never silently install or bypass
them. STANDARD uses the ordinary execution identity, and READ_ONLY denies
write/execute tools. The STANDARD path described below is a separate opt-in,
one-operation approval, not a permanent grant or a default Full Control change.
These routing profiles are not themselves OS-level isolation; do not claim
that an ordinary execution identity with separate administrator privileges is
sandboxed by the profile.

The desired user experience is a compact, deliberate Approve once / Deny
confirmation with the exact operation and device. Biometrics must not be a
product requirement. A trusted host can provide native in-chat confirmation
only where the helper can independently verify the human authorization.
A generic widget callback, unsigned elicitation answer or ordinary chat text
does not constitute that proof. On other hosts use a secure exact-request
handoff, with an independent authenticated approver (a device credential/PIN
or biometric as supported, not a mandatory biometric). The Android source candidate uses hardware-enforced authentication per use
with a secure device credential and optional strong biometrics. Physical
PIN-only acceptance is pending; no new approval or permission release is implied.

## User flow

1. A normal Agent operates under the user's chosen Standard access. It cannot silently elevate, install its own helper, or request a password in chat.
2. When a task requires administrator authority, propose one exact operation. Present the device identity, controller origin, root-level effect, command/arguments, working directory, bounded timeout, reason, and important risks to the owner.
3. The owner reviews the exact bytes on an independently controlled phone signer and chooses Approve once or Deny. A human authentication step is separate from Agent authentication. Do not place the owner signing key on the managed computer, hosted controller, or an AI-controlled terminal. A separately signed mobile approval component, secure key storage and explicit local device pairing are prerequisites.
4. A verified OAuth owner client relays the signed envelope unchanged. The locally opted-in helper independently verifies device, audience, operation, nonce, expiration and signature and consumes the approval atomically. Only the signed operation runs as administrator. No new broad account grant or permanent Full Control switch occurs.
5. Show the result and its audit receipt. An expired, denied, revoked, failed or already-consumed request must never be silently retried. A new operation requires a new approval. Normal Standard work continues unchanged.

Example approval display:

    Administrator action requested — Device: your workstation
    Operation: install an approved OS package
    Exact operation: visible command and arguments (not a hidden token)
    Expires: 60 seconds after signing
    [Deny] [Approve once]

A one-time local administrator setup of the signed privileged helper, independent
owner signer public key, protected ledger and explicit temporary-elevation opt-in
is required. It cannot be performed remotely by an unprivileged Agent. Do not
disable no-new-privileges, enable unrestricted sudo, store a sudo password, or
expose the signing key to the controller.

## Separate ordinary delegated-dispatch reference

The source-only controller dispatch verifier uses a distinct signature domain
and locally pinned controller public key and random grant identity. It binds
an assertion to one exact Full Control operation, recipient, freshness,
current local ceiling and protected one-use ledger. Rotation invalidates old
assertions. It verifies only; it cannot issue a grant or authorize a temporary
Standard operation. An existing independent-owner mode is never implicitly
changed: a separately explicit root-owned combined-mode opt-in permits two
distinct keys and ledgers bound to the same recipient. In combined mode each
proof follows its own admission route; missing, mixed, swapped or malformed
proof is denied. A disposable
helper admission route requires an explicit local root-owned policy. The
candidate denies missing or ambiguous assertions and rejects revoked or
malformed configuration; legacy policy is unchanged. It is not wired to an
Agent, server issuer or installer. A future integration must
verify the current server-side account/device/client grant before issuance,
protect the signing key independently, establish a locally approved trust
record and support explicit revocation and independent owner approval as a
distinct path. Do not treat this reference as a released security feature.

## Implemented slice: disposable, one-operation relay

The existing disabled-by-default owner-job HTTP pilot can opt into a separate
temporary mode only when an exact disposable device, subject and OAuth client
are independently configured. The new mode also requires:

- verified independent OAuth `commandcore:owner-approval` scope (no other
  CommandCore scopes) and ownership of the online device;
- the normal effective device permission to be Standard (not Read Only);
- local maximum Full Control, healthy authenticated helper, independent owner-job
  authorization required, and explicit root-owned temporary-elevation opt-in as
  reported by a compatible signed helper;
- an existing v1 signed envelope, initially only bounded short shell.exec.

The server raises the profile only for that exact dispatch. It never writes the
device profile or account grant. The helper, not the controller, verifies the
signature and consumes the durable replay ledger. A newer helper's probe reports
the separate opt-in only when its root-owned policy has both owner authorization
and temporary_owner_job_authorization_enabled=true. Legacy probes default to
false. Existing signed relay semantics remain unchanged by default. No new MCP tool or public production feature is enabled; the extra pilot flag is off by default.

The pilot is *not* a sandbox for root commands. Even a signed shell command may
change persistent system state. The owner must understand and authorize that
effect. Do not support indefinite root sessions; long-running package/service
operations need structured bounded jobs and separate lifecycle acceptance.

## Implemented slice: request / review / deny / signed relay

The disposable temporary pilot also requires a distinct requester OAuth client
(COMMANDCORE_OWNER_JOB_TEMPORARY_REQUESTER_CLIENT_ID), separate from the
independent approver client and restricted to the same configured owner subject,
recipient and issuer. A Standard-scoped requester creates an immutable bounded
short shell proposal with an execution UUID and five-minute queue lifetime.
Only the separately authenticated approval-only client can review or deny it.
Its OAuth credential cannot access ordinary MCP or REST routes, and no
standing Full Control token is required by temporary approval.

- POST /api/owner-jobs/proposals creates a proposal.
- GET or DELETE /api/owner-jobs/proposals/{execution_id} reviews or denies it
  as the independent approver.
- POST /api/owner-jobs/relay requires a signed job matching the pending proposal
  exactly and consumes the request before dispatch. Missing, changed, expired,
  denied or duplicate requests fail closed. The helper independently validates
  signature and consumes its durable replay ledger.

The requester can GET /api/owner-jobs/proposals/{execution_id}/status for redacted pending, denied, expired or submitted state. Submitted means claimed for dispatch, not execution success. Terminal metadata retains no command or signature and is purged after at most five minutes or the bounded receipt limit. Only the original requester can read the status.

The hosted disposable pilot now requires a separate encrypted durable SQLite
queue (`COMMANDCORE_OWNER_JOB_QUEUE_DB`) and a distinct 32-byte random encryption
key in a service-account-only file (`COMMANDCORE_OWNER_JOB_QUEUE_KEY_FILE`,
canonical Base64, mode 0600, parent 0700). The queue must use a dedicated private
directory and must not share the controller's main database. There is no
fallback to volatile storage when enabled; invalid/missing key, permissions,
store schema or corrupt authenticated payload fail closed. The existing volatile
class remains useful for isolated unit fixtures only.

Pending command arguments are AES-GCM encrypted with immutable owner/client,
recipient, execution ID, audience, expiry and exact configured issuer/pilot binding as associated data. Changing the configured owner, client, recipient or issuer cannot reopen old pending proposals; a separately initialized queue is required. The
controller atomically consumes each proposal before dispatch, across SQLite
connections on one host; restart preserves only unexpired pending requests and
redacted short-lived terminal receipts. A crash after claim never authorizes a
retry, even if dispatch did not finish. The local helper still independently
verifies the signed envelope and consumes its separate replay ledger. A failed
relay is not a successful operation. Terminal rows discard ciphertext, nonce and
approval-specific routing metadata and are bounded; a periodic sweep purges
expired records. Clock rollback cannot revive observed expired approvals.

This is single-host SQLite, not a distributed multi-replica queue. Do not restore
old queue snapshots with pending approvals, copy the encryption key to clients,
enable the pilot against personal devices, or treat encrypted storage as a
replacement for independently signed local helper authorization. Secure-delete
and short retention do not erase existing external backups. Keep command
arguments private and never place proposal bodies in URLs or public audit logs.

For disposable testing, the existing independently operated local signer can
use --proposal instead of --request. It requires independently supplied device
and audience pins, reviews the exact operation and signs the proposal execution
ID with a maximum 60-second lifetime. A separate fixture-only responsive approval preview is in tests/fixtures/owner-approval-preview. It uses synthetic recipients and ephemeral test keys, no network, and signs only the exact displayed bytes once. It is not bundled into the Workspace or a real owner signer.

## Cross-platform authorization contract

The approval request, review, signature, expiry, one-use execution identity,
terminal status and audit rules are one product workflow. They do not grant
more authority than each local operating system independently permits. A
server-side adapter registry defaults unknown or unaccepted platforms to
ineligible. The current disposable pilot remains Linux-only even when another
platform claims matching capability flags. Until independent signed Windows
service admission is implemented and accepted, the Windows privileged service
rejects any owner-job or temporary-owner-job transport fields and any policy
requiring the unsupported independent authorization, rather than treating them
as ordinary Full Control. Existing ordinary Windows requests remain unchanged. Do not use these flags as runtime
attestation or expose an untested adapter.

| Platform | Intended local adapter | Current one-operation approval state | Required acceptance |
| --- | --- | --- | --- |
| Linux x86_64 / ARM64 | Existing signed root helper, explicitly locally opted in | Disposable pilot | Signed fresh install and upgrade, exact one-use dispatch, offline denial, rollback and revocation |
| Windows x64 / ARM64 where supported | Independently installed signed privileged service, OS-authenticated local IPC, restrictive service and ledger ACLs | Native one-use acceptance pending | Actual desktop UAC setup; exact signed operation, replay across service restart, denial under foreign standard user, revocation, upgrade and removal |
| macOS Intel / Apple Silicon | Signed and approved privileged LaunchDaemon using Service Management and authenticated IPC | Native adapter missing | Actual administrator-approved install, signature and IPC identity, exact one-operation local authorization, replays, denial, reboot, removal and revocation on both architectures |
| Android | Official runtime permissions and, for properly provisioned managed devices, DevicePolicyManager operations | Platform-permission approval only; no general root | Actual permission dialogs, deny/revoke, app sandbox isolation and supported managed-device APIs; no root or accessibility abuse |
| iOS / iPadOS | Official user permissions and appropriately provisioned device-management operations | Platform-permission approval only; no general root | Actual device enrollment/permission and revocation acceptance; no arbitrary elevated shell |

The signed operation format must identify an exact tool and arguments; future
adapters must validate platform-specific path syntax and operation semantics
before dispatch. The Linux shell fixture is not a portable Windows/macOS
implementation. Unsupported operations return a clear not-eligible result.
Separate platform tests must verify that approval never silently raises the
persistent permission profile. No new production activation is implied.

## Release roadmap

- [x] Disposable authenticated proposal queue, distinct requester/approver, bounded lifetime, immutable exact operation binding, denial and one-use relay.
- [ ] Production durable multi-replica queue and tenant isolation acceptance; audit/redaction, cancellation and revocation. Never approve a different job or arguments based on an untrusted label.
- [x] Fixture-only mobile review preview and exact-byte signing protocol tests (no real keys, no network).
- [x] Standalone Android offline signer source and branded native review screen
  (Android 11+, separate application ID, no Internet/Agent service, hardware-enforced
  per-use AES-GCM wrapping with optional biometrics, exact scoped payload). Source candidate only; never
  trust the CI debug build on a real device. See agent/android/ownerapproval/README.md.
- [ ] Independent phone signer release and physical device acceptance with secure key storage, direct human authentication,
  independently verified recipient/device binding, review of exact operation, and
  owner-controlled revocation. Do not reuse managed Agent keys or trust a signing
  UI that an untrusted controller can replace. A physical phone without any
  biometric enrollment must be able to approve once and deny through an
  independently authenticated supported method; biometrics are optional.
- [x] Pilot-only compact MCP request, status and requester cancellation card with
  host light/dark theme and readable structured/text fallback. The request tool
  does not authorize or execute anything. Review opens an exact-request HTTPS
  handoff, not the Workspace dashboard; no approval is represented by clicking
  the card, an elicitation response or ordinary chat text.
- [ ] Pair the independent signer and make direct authenticated request review
  available from the phone (verified app link and exact operation binding). A
  native human-only host confirmation can be used only if independently
  verifiable by the local privileged helper. Until then, the card opens the
  review handoff and requires the separate signer. No implicit permission switch.
  Test real hosts with/without MCP Apps support separately: record inline UI
  rendering and independently authenticated fallback acceptance as distinct
  results. Opening an elicitation URL, abandoning the handoff, or a generic
  remembered host write confirmation is not the exact-operation decision;
  none may execute a pending request. The Android source now
  validates exact review-link origin and request ID against independently
  paired identity, including returned proposal ID. The offline application
  does not yet receive links or connect to a server. Register a distinct
  native OAuth public client and verified App Link for the signed companion;
  no hosted page or MCP client may possess the signing key.
- [ ] Signed Linux helper and native Agent rollout, independent local owner-key
  provisioning and signed upgrade/rollback. Keep feature disabled until actual
  disposable-device acceptance.
- [ ] Verify normal commands cannot elevate, approved command runs once as root,
  profile remains Standard, missing opt-in/old helper/foreign owner/wrong OAuth
  client/altered arguments/expired signature/replay after restart all deny. Test
  request/approval from real phone, controller compromise, concurrent requests,
  cancellation, disconnection and audit redaction. Test signed Windows equivalent
  separately, never assume parity.
- [ ] Review production activation and owner recovery/revocation. Explicitly
  coordinate with existing permission and release policies; no production rollout
  based on synthetic tests alone.

See OWNER_JOB_AUTHORIZATION.md, OWNER_JOB_HELPER_GATE.md and OWNER_JOB_HTTP_PILOT.md.
