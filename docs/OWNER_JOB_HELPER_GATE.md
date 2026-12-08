# Optional local privileged-helper approval gate

This source-level implementation adds an optional independent owner signature
check to the Linux privileged helper. It is not enabled by default and is
not yet a public product workflow. Python and Rust Agent transport can carry
an `owner_job` envelope in a `job.request`; the helper independently verifies
it before new FULL_CONTROL execution. The hosted controller does not yet
provide the request/approval/relay workflow. The independent signing UI and
signed install/update acceptance are still required.

A local administrator, using independently controlled access (never the
hosted remote control channel), provisions a dedicated root-owned mode 0700
ledger directory, a non-replaceable root-owned policy, and a new mode 0600
SQLite ledger using `commandcore_agent.owner_job_guard.initialize_ledger`
with an absolute path. It refuses to overwrite an existing ledger. Keep the
owner private key outside the controller and remote execution identity.
The optional root policy key `owner_job_authorization` is an object with
exactly four nonempty strings: `public_key_b64` (Ed25519 raw public key),
`device_id`, `audience`, `ledger_path`. Malformed configuration or missing,
untrusted, corrupt or inaccessible ledger fails closed. Never reset or restore
an older spent ledger. No automatic creation or repair is allowed on dispatch.

The authenticated helper checks the exact signed profile, execution ID, tool
and arguments, recipient, freshness, and local FULL_CONTROL policy. It
atomically consumes the approval in the protected ledger before dispatch and
uses only the signed arguments. Reuse after restart is denied. The helper
advertises `owner_job_authorization_required` in its capability probe.
Existing deployments without the optional policy key retain their behavior.

This is a new-job gate, not a sandbox: READ_ONLY and STANDARD operations
outside the helper (including arbitrary ordinary-user commands), GUI session
tools and cancellation are not covered by the signed root-helper gate.
Authenticated cancellation remains possible as an availability tradeoff.
Do not give the ordinary execution identity sudo, Docker, helper configuration
write access or control of the independent signer. Deliberately approved
unrestricted root commands can still change the local trust boundary. Root
or signer compromise is outside this guarantee. Ledger capacity, trusted
clock, revocation, independent approval UX, secure installer distribution,
actual hostile-controller and multi-user acceptance remain release gates.

## Experimental Windows admission primitive

With `windows-helper-ipc-experimental` on Windows, `WindowsProbeGate::admit_execute`
combines the helper request HMAC, freshness and the same bounded in-memory nonce
cache used for probes with independent owner-job verification and durable ledger
consumption. It returns only the verified signed operation; it does not dispatch
or grant execution. The existing disposable SCM fixture calls this API only
during startup for its independently signed fixed marker-read vector. It
constructs the fixture transport MAC locally using a fixed CI clock; it does
not accept execute requests over its named pipe. No production Windows helper
is enabled by this API.

The fixture pins the existing administrator-owned writable ledger without
write/delete sharing, rechecks its ACL and file attributes, and reads a bounded,
administrator-provisioned owner public key and opt-in/recipient settings.
Changes to those settings deny further fixture probes until restored or the
service is restarted with valid provisioning. A replay-mode restart verifies
existing exact consumption evidence without dispatching another fixed child.
This relies on the existing fixture-specific administrator-controlled
Program Files parent, not a general protected-path validator.

A caller must authenticate the OS pipe peer and protect the pipe namespace,
transport secret, owner public key, recipient and local policy independently;
enforce explicit local opt-in and the permission ceiling; and supply the correct
independently protected, already initialized writable ledger handle. The API does
not validate file ownership, ACLs, handle identity or key provenance. Share one
gate across all connections and probes for the service lifetime, serialize
access, and supply a trustworthy clock. The ledger must persist across restarts
and must not be reset or replaced. The HMAC-authenticated transport nonce is
spent even when later checks fail. A failed ledger write or sync may leave a
consumed or torn ledger, which requires operator investigation and fails closed.
The frame is limited to 4096 bytes, including its JSON encoding; the API does not
provide framing or enforce a trailing newline.
