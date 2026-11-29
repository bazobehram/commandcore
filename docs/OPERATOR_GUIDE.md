# Operator guide

The operator panel is the human administration surface for devices, enrollment,
grants, audit summaries, and release state.

## First deployment

1. Configure the server and persistent database.
2. Put it behind verified HTTPS/WSS.
3. Configure an OAuth/OIDC provider for remote users.
4. Keep public bootstrap/recovery disabled except during a deliberate recovery
   workflow.
5. Enroll a non-critical test device first.
6. Grant READ_ONLY or STANDARD explicitly.
7. Validate revocation before onboarding critical devices.

## Enrollment

Review:

- device display name;
- platform and architecture;
- local public identity;
- verification code;
- requested local ceiling.

Approval claims the device identity. Operational account access is a separate
grant choice.

Never auto-grant FULL_CONTROL during enrollment.

## Device access

A manager can administer a device without necessarily having shell authority on
it. Management and operation grants are separate concerns.

**Authentication is not device authorization.** The configured identity
provider (Better Auth on the public service) verifies the person signing in and
provides a stable subject. It must not decide whether an Agent may be enrolled
or which device permissions apply.

With a signed first-party panel session, a designated device manager can review
enrollment, approve a device, and change READ_ONLY / STANDARD / FULL_CONTROL
in the CommandCore panel, regardless of OAuth access-token scopes. These
changes require the manager record in the CommandCore database, origin/CSRF
protection, device state and the Agent's locally approved capability ceiling.
Login alone does not create any device grant; FULL_CONTROL is never automatic.

For external OAuth/MCP clients, token scopes remain an **additional API access
ceiling**, not the source of device grants. Effective tool execution permission is
bounded by client scope, the explicit CommandCore device grant and server
profile, and the Agent's local ceiling. A full-scoped OAuth token cannot raise
a device's grant or local ceiling by itself.

Identity-provider migration changes subjects: explicitly prove and map each
existing device manager and grant to the newly authenticated owner before
removing the old provider. Never match users or grant device access by email
alone; do not disable a working public login before the replacement and
reviewer path are accepted.

## Revocation and rotation

Revocation disconnects the device and removes operational visibility for accounts
that no longer have access.

Device key rotation is initiated locally. Treat emergency credential replacement
as a separate recovery action.

## Audit

Use audit/activity views for execution identity, status, duration, and redacted
operation metadata.

Audit systems should not retain raw access tokens, refresh tokens, private keys,
environment secrets, file payloads, or unredacted shell secrets.

## Backups

Before a server upgrade:

- take a verified SQLite backup;
- record the running server version/image;
- retain the previous application artifact;
- keep configuration backup owner-only;
- verify database restore in an isolated path.

Do not overwrite a live SQLite database file while the server is running.

## Release operations

Release signing private keys must stay off the internet-facing server.

Before rolling out an Agent update, confirm the device advertises trusted update
configuration. Use canary/ring rollout only after local trust is configured and
rollback has been tested.

## Production acceptance

Fixture tokens and simulated Agents validate code paths but do not replace
end-to-end acceptance with the actual OAuth provider, MCP client, reverse proxy,
and operating system used by the deployment.

Start acceptance on a disposable or non-critical device and escalate authority
only after read-only/standard behavior is proven.
