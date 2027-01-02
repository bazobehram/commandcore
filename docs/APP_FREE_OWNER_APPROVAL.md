# App-free owner approval: candidate architecture (not implemented)

Status: design review only. The Android hardware lab is an optional offline
acceptance fixture, not a customer installation requirement. The current
temporary-elevation pilot stays disabled. Existing FULL_CONTROL authorization,
STANDARD execution routing, READ_ONLY denial and helper local limits do not change.

Offline lab evidence (2027-01-02): one physical Android phone reported
PASS for the credential-authenticated synthetic operation on lab source
commit abbd4b4b2d30a7e67f71b418a484cd94ad0b7b8a. This confirms the
local test signature only; cancellation, denial and real deployment
remain separate acceptance checks.

## Client experience

A chat request creates a pending, immutable, expiring proposal, never an
administrator action. Present the device, exact operation and risk in a
theme-aware MCP card where available. Plain text with a link remains a
fallback for hosts without Apps UI. A host-native approval may substitute for
the independent review only when its authorization evidence can actually be
verified independently and is bound to the exact operation. Generic tool
approval, a widget callback, a chat message, or an accepted elicitation is
not such evidence. Clients can auto-approve or script form input.

The app-free candidate is an authenticated browser review, ideally opened via
the host's URL elicitation affordance, or the existing review link. A URL-mode
accept response is not proof the review completed. The user never enters a
password, PIN or biometric data into MCP chat. Browser operating-system
authentication can use a PIN, passphrase or a supported security key, with
biometrics optional. Credential availability must be tested on each platform.
No capability or approved device should be silently downgraded on failure.

## Security decision before implementation

WebAuthn is promising, not a substitute for transaction review. A normal
login passkey assertion authenticates a credential to a relying party; the
authenticator does not independently display an arbitrary shell command.
An untrusted controller could misrepresent a request on the review page.
Do not replace the current independent signer with a controller-signed token,
an ordinary login cookie, an agent bearer, or a user-click flag.

Evaluate a separately controlled and audited approval origin/session as the
trusted review surface, independent of the requesting agent and managed
device. The exact displayed immutable operation must be bound to the
cryptographic transaction challenge and the local helper's trusted
authorization record. Independently provision and revoke the approver's
public credential; consider hardware-backed, device-bound credentials and
the documented implications of synced passkeys before accepting them.
Protect the trusted review deployment, enrollment and recovery pathways
from an agent or compromised request controller. Reuse mature WebAuthn
libraries; no bespoke cryptographic verifier. A separately reviewed local
adapter is required; WebAuthn assertions cannot be passed as existing v1
Ed25519 envelopes.

If this trust separation cannot be maintained, retain the independent signer
or withhold temporary elevation. Do not expose approval as an MCP tool.
Neither generic host consent nor a server-generated receipt is sufficient
to elevate a STANDARD device. A current locally authorized FULL_CONTROL
profile continues through its existing route, without the new approval.

## Acceptance gates (isolated first)

- Exact review and allow/deny/cancel in mobile and desktop browsers without
  a separate app. Verify real supported PIN/password/security-key behavior;
  an emulator alone is not physical-device evidence.
- Independent human authentication and operation binding, including tamper,
  origin mismatch, wrong account/device, replay, stale grant, expiration,
  conflicting decisions, cancellation, missing credential and revoked
  access. An agent with the requester token must never be able to approve.
- Browser review UI is independently trusted; no confirmation through URL
  navigation, automatic action, or forged client output. Private proposal
  content stays out of links and public logs.
- Explicit local trust setup and fail-closed platform adapters, initially
  disposable Linux only. Windows/macOS require separate verified signed
  helper admission; Android/iOS use only supported OS permissions.
- Actual host-specific rendering and fallback in ChatGPT, Claude, Cursor
  and VS Code. Test unsupported, auto-approval, and no-UI paths. Never claim
  generic protocol support is actual client acceptance.
- No production activation until all applicable gates pass and rollback is
  verified. Test with synthetic operations that have no privileged effects.

## Primary references (reviewed 2027-01-02)

- [MCP URL elicitation](https://py.sdk.modelcontextprotocol.io/v2/handlers/elicitation/):
  navigation consent is separate from completion.
- [OpenAI plugin reference](https://developers.openai.com/plugins/reference):
  approval-gated widget inputs and host-provided UI visibility.
- [Claude Code hooks](https://code.claude.com/docs/en/hooks):
  elicitation hooks can answer on behalf of the user.
- [Cursor auto-review](https://cursor.com/changelog/auto-review):
  agent actions can be automatically classified and allowed.
- [VS Code approvals](https://code.visualstudio.com/docs/agents/run/approvals):
  permissions and saved approval scopes are host-managed.
- [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/):
  registered credentials, challenge/origin verification and user verification.
- [Google passkeys](https://developers.google.com/identity/passkeys):
  supported screen-lock modes and passkey behavior.
