# Disposable owner-job HTTP pilot

This is disabled by default. It is not an advertised MCP tool, general public
feature, or approval UI. No production environment should enable it yet.
Only enable on an independently reviewed disposable test deployment with the
exact newly installed and signed Agent/helper, protected helper policy, owner
key and ledger. The operator must verify those independently: a claimed
capability is not attestation, and old helper versions could ignore envelopes.

The feature requires OAuth, public bootstrap disabled, no private owner
restriction, HTTPS audience, and exactly one configured disposable device
UUIDv4, OAuth subject and OAuth client ID. The feature uses
COMMANDCORE_OWNER_JOB_PILOT_ENABLED, COMMANDCORE_OWNER_JOB_PILOT_DEVICE_ID,
COMMANDCORE_OWNER_JOB_PILOT_SUBJECT and COMMANDCORE_OWNER_JOB_PILOT_CLIENT_ID.
The route POST /api/owner-jobs/relay accepts only the exact signed envelope
from the local owner signer, using a verified full-scope bearer. Cookies do
not authorize the route. Body size is bounded to 96 KiB and read time to five
seconds. It passes the unchanged envelope to the existing internal relay.
It cannot sign an operation. The device helper remains the authority.

A real externally reachable acceptance environment, dedicated independent
OAuth client and actual signed installation are prerequisites. Never use this
route for personal devices based on synthetic tests alone. Existing public MCP
discovery and ordinary operations are unchanged. The feature is not the
complete owner-facing product and does not sandbox approved root operations.


The separate COMMANDCORE_OWNER_JOB_TEMPORARY_PILOT_ENABLED flag defaults off
and requires this same independently configured disposable pilot. It permits
a single signed short shell operation while persistent access remains Standard,
only if the compatible helper advertises explicit local temporary opt-in.
See TEMPORARY_ADMIN_APPROVAL.md. No production activation or phone signing UI
is implied by this test-only addition.

The temporary pilot also requires a distinct experimental requester client
(COMMANDCORE_OWNER_JOB_TEMPORARY_REQUESTER_CLIENT_ID). Only that exact
Standard-scoped owner client can create a bounded proposal and only the
independent approval-only client can read/deny it. The temporary signer
requires only the dedicated `commandcore:owner-approval` resource scope; a
normal Full bearer or a token mixing other CommandCore scopes is rejected.
The approval-only bearer and configured signer client are refused by normal
MCP/REST authentication even if an OAuth provider issues broader scopes. A queued proposal
must match the signed envelope before relay; it is consumed once. Queue storage is bounded and encrypted at rest using a separate durable SQLite
file and independent service-held random key; see TEMPORARY_ADMIN_APPROVAL.md.
It is tested across restart and shared-host connections, not distributed
replicas. A missing/invalid store fails closed and never falls back to volatile
storage or authorizes another request. Production remains disabled.
