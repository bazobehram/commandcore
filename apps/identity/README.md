# Self-hosted identity service candidate

**Experimental; not a production deployment or supported release.** CommandCore
continues to be an OAuth resource server. This optional standalone identity
service uses Better Auth, its OAuth provider and CIMD plugin. It is not bundled
into the existing CommandCore container.

The candidate targets Node.js 24, with a locked dependency tree and a separate
private SQLite database. Existing providers and installations are unchanged.
It does not assign device permissions, grant server-admin scope or issue
client-credentials access tokens.

## Installation boundary

Run the service as an unprivileged dedicated identity, with a private persistent
state directory (0700) and immutable, operator-owned application files. Install
the locked dependencies with `npm ci --legacy-peer-deps --ignore-scripts`.
The listener is loopback-only. An independently configured trusted HTTPS reverse
proxy must set the canonical Host and overwrite forwarding/IP headers, and
must not expose the listener directly.

Required environment:

- `COMMANDCORE_IDENTITY_ORIGIN`: canonical HTTPS origin, with no path.
- `COMMANDCORE_IDENTITY_STATE`: absolute dedicated state directory.
- `COMMANDCORE_IDENTITY_PORT`: loopback listener, defaults to 43117.
- `COMMANDCORE_IDENTITY_CIMD_CLIENTS`: exact reviewed CIMD client URL allowlist (automatically includes reviewed Claude MCP metadata URLs when configured).
- `COMMANDCORE_IDENTITY_CIMD_POLICY`: optional `allowlist` (default) or `public` (permits public HTTPS CIMD URLs while blocking non-HTTPS, IP literals, userinfo, custom ports, root paths, and private/reserved TLDs).
- `COMMANDCORE_IDENTITY_ALLOW_PUBLIC_DCR`: optional `true` to enable unauthenticated RFC 7591 PKCE-only dynamic client registration for MCP clients such as Cursor, Codex, and generic MCP connectors (defaults to `false`).
- Optional Google client ID and secret file path:
  `COMMANDCORE_IDENTITY_GOOGLE_CLIENT_ID` and
  `COMMANDCORE_IDENTITY_GOOGLE_CLIENT_SECRET_FILE`. Neither is supplied here.

The identity sign-in screen uses the reviewed responsive assets under `ui/`. Google is the primary action when configured, with an expandable email fallback for separately provisioned local accounts. Signed OAuth login requests are carried forward; unrelated URL query parameters (such as tracking tags) are never accepted as signed OAuth context. Direct social sign-in returns to `/identity/complete`, not the legacy Auth0 login. The continuation page confirms the Better Auth session and resumes only signed provider requests. The reverse proxy must allow `/identity/complete`, `/identity/complete.js`, `/identity/api/get-session` and `/identity/api/oauth2/continue` in addition to existing identity paths.

The current candidate disables public email signup. Email account provisioning
and panel registration are local operator modes; do not expose these modes as
network endpoints. Google signup requires a separately configured Google OAuth
client and actual acceptance. No provider secrets, account databases, signing
keys or reviewer credentials belong in this repository.

## Integration contract (example only)

With an example HTTPS origin, the CommandCore backend needs:

```dotenv
COMMANDCORE_OAUTH_ENABLED=true
COMMANDCORE_OAUTH_ISSUER=https://commandcore.example.com/identity/api
COMMANDCORE_OAUTH_AUDIENCE=https://commandcore.example.com/mcp
COMMANDCORE_OAUTH_JWKS_URL=https://commandcore.example.com/identity/api/jwks
COMMANDCORE_OAUTH_AUTHORIZATION_SERVERS=https://commandcore.example.com/identity/api
COMMANDCORE_PANEL_OAUTH_AUTHORIZATION_URL=https://commandcore.example.com/identity/api/oauth2/authorize
COMMANDCORE_PANEL_OAUTH_TOKEN_URL=https://commandcore.example.com/identity/api/oauth2/token
COMMANDCORE_PANEL_OAUTH_TARGET_PARAMETER=resource
COMMANDCORE_OAUTH_DISCOVERY_SCOPES=commandcore:read,commandcore:standard,commandcore:full
COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED=false
COMMANDCORE_RECOVERY_ENABLED=false
```

The panel OAuth client ID must come from actual registration in the identity
service. The proxy must route /identity/ and the exact RFC 8414 metadata path
/.well-known/oauth-authorization-server/identity/api to the identity service.
Retain CommandCore's existing protected-resource metadata, /auth/callback,
MCP, Agent, Workspace and distribution routes. Do not change any other service.

## Identity, OAuth clients and device permissions

Google or email sign-in proves only the account's identity. It does not
classify the account as READ_ONLY, STANDARD or FULL_CONTROL: those profiles
apply to what an agent may do on a particular enrolled device.

For the trusted first-party CommandCore web panel, effective device
permissions intersect the device's server policy, the user's explicit
per-device grant and the agent's locally approved ceiling/helper readiness.
The panel is not a global permission level. Third-party apps such as ChatGPT
retain their own OAuth client scopes as an additional API boundary, but
OAuth permission alone can never create a device grant or raise local limits.

The existing same-origin panel OAuth registration can skip consent only after
an operator verifies its name, exact callback, client type and allowed scopes.
Run the read-only validation in trust-first-party-panel.py, then apply with
a fresh root-only SQLite backup. Other external/CIMD clients remain unchanged.

## Evidence and remaining acceptance

The isolated provider lab passed authorization-code, PKCE, RS256 resource-token,
refresh-rotation, two-subject and admin-scope denial checks. The existing Python
OAuth verifier accepted the provider's signed fixture tokens. A separate
persistent HTTP fixture passed account sign-in and restart checks. The actual
public ChatGPT CIMD document was accepted by an isolated provider fixture.

This exact service source passed syntax and anonymous loopback HTTP checks:
health, expected issuer, CIMD advertisement, PKCE advertisement, absence of
machine/admin grants, invalid Host rejection, and login-page rendering. These
are not end-to-end authentication or production acceptance.

Before enabling any public route, require full acceptance of this exact
candidate: operator provisioning and persistent panel registration, real
browser login/consent/callback and logout, Google OAuth if offered, account
recovery and rate-limit review, actual ChatGPT client token exchange and
MCP calls for two isolated accounts, cross-account denial, operational device
grants and local ceilings, security review, independent backup and rollback.
Identity-provider replacement changes the issuer and subject namespace; never
copy grants solely by email. Do not share a data directory with CommandCore
or expose administrative APIs. Existing sessions, reviewer access and clients
need an explicit migration/renewal plan. Live promotion must use the separately
reviewed operator procedure; this candidate does not change that procedure.
