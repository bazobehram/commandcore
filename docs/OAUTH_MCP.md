# OAuth and MCP integration

CommandCore is an OAuth-protected MCP resource server. It intentionally does not
implement a custom authorization server.

Use an established OAuth 2.0/OIDC provider and configure CommandCore to verify
tokens according to that provider's published metadata.

## Validation requirements

For every bearer access token, CommandCore validates:

- signature;
- permitted algorithm;
- issuer;
- audience/resource;
- expiry and not-before when present;
- required CommandCore scopes.

Only after token validation does CommandCore evaluate account-to-device grants,
server permission profile, and device-local ceiling.

## Scopes

CommandCore defines these application scopes:

~~~text
commandcore:read
commandcore:standard
commandcore:full
commandcore:admin
~~~

offline_access is provider/client-specific and does not itself grant CommandCore
device authority.

Use least privilege. A client that only needs inspection should not receive
STANDARD or FULL_CONTROL.

## Effective authority

~~~text
effective authority =
    OAuth scope
    AND explicit account-to-device grant
    AND server permission profile
    AND device-local permission ceiling
~~~

A valid OAuth token without a device grant cannot operate that device.

## Discovery and PKCE

Public interactive clients should use Authorization Code with PKCE S256 when
supported by the provider. Exact registration details vary by MCP client and
provider.

Keep client-specific setup under docs/clients/. Do not weaken the server model to
accommodate one vendor-specific shortcut.

## Protected resource metadata

Internet-facing deployments should publish correct protected-resource metadata
for the MCP endpoint so clients can discover the authorization server and scopes.

Example resource:

~~~text
https://commandcore.example.com/mcp
~~~

The configured audience/resource must match the token issued by the provider.

The `scopes_supported` list advertises the resource's supported OAuth scopes;
it does **not** grant permissions. By default CommandCore advertises only the
three user-facing scopes `commandcore:read`, `commandcore:standard`, and
`commandcore:full`. The privileged `commandcore:admin` scope is **not** included
in public discovery by default.

Initial unauthenticated `401 Unauthorized` `WWW-Authenticate` challenges on both
`/mcp` and `/mcp/core` advertise the same public discovery scope set so MCP
clients that prioritize the `401` challenge `scope` parameter over
`scopes_supported` (per the MCP Authorization specification) request the
complete user-facing scope set during consent rather than getting stuck on
`commandcore:read`.

For runtime step-up authorization when a caller holds a narrower token than a
tool requires:

- Generic MCP `2025-11-25` clients receive an HTTP `403 Forbidden` response with
  `WWW-Authenticate: Bearer ..., error="insufficient_scope", scope="<cumulative scopes>"`
  before SSE streaming or tool dispatch starts.
- ChatGPT Apps SDK requests (`openai/*` metadata) and modern `2026-07-28` or
  pre-`2025-11-25` legacy protocol clients continue to receive an HTTP `200`
  JSON-RPC tool error with `_meta["mcp/www_authenticate"]` carrying the
  cumulative scope challenge.

Operators may explicitly override the advertised set using, for example:

~~~env
COMMANDCORE_OAUTH_DISCOVERY_SCOPES=commandcore:read,commandcore:standard,commandcore:full
~~~

This optional setting changes **only** protected-resource discovery metadata and
the initial `401` `WWW-Authenticate` challenge scope list.
Startup rejects unknown, duplicate or empty configured values. It never changes
JWT scope checks, management API authorization, device ownership, grants or
device-local FULL_CONTROL. An operator must explicitly configure admin to
advertise it. Omitting admin from discovery does not prove the identity
provider cannot issue admin: audit its real RBAC configuration.


## Browser/operator panel

The operator panel should use a public Code+PKCE client where possible. Tokens
remain server-side or in appropriately protected session handling; do not expose
refresh tokens to browser JavaScript.

Use same-site/HttpOnly cookies, state validation, and exact callback URLs.

### Operator configuration checklist

Register the panel as a public Authorization Code + PKCE client with the exact
redirect URI `https://commandcore.example.com/auth/callback`. Replace the example
origin throughout. Configure the identity provider to issue asymmetric-signed JWT
access tokens for your MCP resource and the required CommandCore scopes; opaque
access tokens are not this server's validation path.

| Server setting | Value to obtain/configure |
|---|---|
| `COMMANDCORE_OAUTH_ENABLED` | `true` after configuring the provider |
| `COMMANDCORE_PUBLIC_BASE_URL` | Canonical HTTPS origin |
| `COMMANDCORE_MCP_BASE_URL` | Canonical resource URL ending in `/mcp` |
| `COMMANDCORE_AGENT_BASE_URL` | Canonical WSS URL ending in `/agent` |
| `COMMANDCORE_PANEL_OAUTH_CLIENT_ID` | Registered public panel client ID |
| `COMMANDCORE_OAUTH_ISSUER` | Exact issuer claim, including a trailing slash if used |
| `COMMANDCORE_OAUTH_AUDIENCE` | Audience/resource the provider puts in the access token |
| `COMMANDCORE_OAUTH_JWKS_URL` | Provider's published asymmetric signing-key URL |
| `COMMANDCORE_OAUTH_AUTHORIZATION_SERVERS` | Provider authorization-server origin(s) |
| `COMMANDCORE_OAUTH_ALGORITHMS` | Matching supported asymmetric algorithm allowlist |
| `COMMANDCORE_OAUTH_DISCOVERY_SCOPES` | Optional comma-separated provider-supported scopes; metadata only |

**Panel endpoint compatibility:** by default the browser login builds
`<issuer>/authorize` and `<issuer>/oauth/token`. For providers using different
paths, copy the verified authorization and token endpoints from the provider's
discovery metadata into `COMMANDCORE_PANEL_OAUTH_AUTHORIZATION_URL` and
`COMMANDCORE_PANEL_OAUTH_TOKEN_URL` together. Both must be HTTPS URLs on the
configured issuer origin, without embedded credentials, query or fragment.
For example, a provider mounted at `https://auth.example.com/api/auth` may use
`https://auth.example.com/api/auth/oauth2/authorize` and
`https://auth.example.com/api/auth/oauth2/token`. Set
`COMMANDCORE_PANEL_OAUTH_TARGET_PARAMETER=resource` if required by RFC 8707.
JWT verification, scope ceilings and device grants remain unchanged. Discovery
is not fetched dynamically; the operator must verify the issuer and endpoints.

Use [the client guides](README.md#client-integration) for the separate MCP client's
registration requirements; the panel's callback is not that client's callback.
After login, verify scopes and explicit device grants with a real request. Keep
public bootstrap and recovery disabled for normal remote operation. A passing
`/healthz` check does not validate any of these provider settings.

## auth.whoami

auth.whoami may expose only verified identity context needed for diagnostics:

- subject;
- issuer;
- scopes;
- effective device grants.

It must never return access tokens, refresh tokens, cookies, authorization
headers, client secrets, private keys, or raw credentials.

## Provider-neutral acceptance

For any OAuth/OIDC provider:

1. verify discovery/issuer metadata;
2. obtain a least-privileged access token through the real client flow;
3. confirm auth.whoami;
4. confirm the intended device grant;
5. verify wrong issuer is rejected;
6. verify wrong audience/resource is rejected;
7. verify expired/not-yet-valid tokens are rejected;
8. verify missing scope is rejected;
9. revoke the device grant and confirm access denial;
10. test refresh behavior separately if the client requires long-lived sessions.

Provider pricing, product tiers, and client UI behavior change over time and
should not be encoded as CommandCore security assumptions.
