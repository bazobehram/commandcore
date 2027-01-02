# App-free one-operation administrator consent (disabled candidate)

The existing independently keyed approval pilot remains separate and disabled.
This alternative reduces product integration to a first-party account review
and the already installed controller-trusting privileged helper. It does not
require a mobile APK, biometric enrollment, a new signing key or OS-specific
confirmation implementation.

- A Standard-authorized MCP client can propose one short exact shell operation.
  It cannot approve or execute that proposal. The review link opens a compact
  same-origin page with the device, exact arguments, Approve once and Deny.
- Only the owner's verified first-party OAuth panel session with Full scope
  can review/decide. An MCP bearer or bootstrap panel session is rejected.
  The POST requires same origin and a session/request-bound anti-CSRF token.
  The page disallows embedding and script execution, uses platform color
  preferences and escapes exact command JSON.
- Only an online owner device with standing STANDARD, local FULL_CONTROL and
  an already authorized privileged helper is eligible. Explicitly independent
  or controller-signature-enforcing helper policies and missing capability
  evidence are not eligible. Nothing installs or changes a helper or persistent
  permission.
- Consume the exact proposal atomically before dispatch; record approval;
  recheck the existing session, current device permission and local capability
  immediately before transport. Never silently retry. Ordinary FULL_CONTROL
  and READ_ONLY paths are unchanged.
- The existing bounded in-memory queue is appropriate for this single-process
  candidate; restart loses pending approvals and fails closed. No pending
  approval persists to disk. Actual job status is read from existing job
  history, not inferred from the approval.

Trust boundary: this is account-session consent for the existing legacy
controller-trusting helper, not independent hardware-backed human presence.
An AI that can control the owner's authenticated browser can operate that
account's existing UI; keep the approval browser under human control. Generic
MCP tool approval, chat text and widget callbacks are not approval authority.
Do not use this path for an independently keyed helper or represent it as
equivalent to the independent cryptographic pilot.

Candidate flag: COMMANDCORE_OWNER_ACCOUNT_CONSENT_ENABLED=false by default.
For a limited acceptance rollout, configure both
`COMMANDCORE_OWNER_ACCOUNT_CONSENT_PILOT_SUBJECT` (the exact OAuth owner subject)
and `COMMANDCORE_OWNER_ACCOUNT_CONSENT_PILOT_DEVICE_ID` (one canonical UUID).
A partial or invalid scope refuses startup; all other subjects and devices
remain ineligible, including before dispatch. The flag is still required.
Use a disposable enrolled device which the actual owner has personally
approved; never change a real device's grant to force pilot acceptance.

Only test it in an isolated HTTPS OAuth deployment; it is mutually exclusive
with the independent pilot. No rollout claim is made until real-device and
signed-in host acceptance, security review and supported platform evidence.
Isolated acceptance covers MCP request, authenticated review, CSRF, denial,
duplicate approval, permission change before transport, ordinary Full Control
and Standard dispatch, plus an actual harmless UID check through the existing
Linux helper inside a network-isolated disposable container. A real signed-in
MCP host and Windows native helper acceptance are not yet claimed.

The initial implementation only proposes bounded shell.exec operations;
platforms without an eligible helper correctly refuse. No new mobile app is
needed to approve a supported desktop's operation.
