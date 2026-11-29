# Independent owner authorization — reference implementation

Status: **reference verifier, not live Agent enforcement**. Hosted migration
still requires integration and end-to-end acceptance. No existing job path or
privileged-helper authority is changed by this reference.

An independently controlled owner authorizer signs the exact operation bytes,
not a controller assertion that an operation was approved. The trusted public
key and allowed recipient are provisioned locally through independent owner
administration; the private signing key must never reside on the hosted
controller. An approval UI must display the exact operation that it signs.

Version 1 envelope has exactly two canonical base64 fields: payload_b64 and
signature_b64. Ed25519 signs ASCII domain commandcore-owner-job-v1 followed by
a NUL byte and the exact UTF-8 JSON payload. No JSON reserialization is needed.
The payload binds version, device_id, audience, execution_id, nonce (32 random
bytes encoded as lowercase hex), issued_at and expires_at (integer epoch
seconds, at most 60 seconds apart), profile, tool and arguments. Unknown or
duplicate fields, invalid UTF-8, non-integer JSON numbers, negative zero, out-of-range safe
integers and excessive size/nesting are rejected. Execute ONLY decoded
verified arguments, never alternate unsigned transport fields. Profile must
also satisfy the local ceiling and tool permissions.

The reference SQLite ledger consumes both nonce and execution identity
atomically before dispatch; duplicate or concurrent approval reuse fails.
It deliberately retains all consumed approvals; storage limits and trusted
clock policy need a production design. Ledger errors must deny execution.
The caller must protect the ledger, its parent and sidecars from the remote
execution identity. No automatic restoration of a stale ledger is permitted.
A consumed but interrupted job requires a new owner authorization.

The Python and native Rust reference verifiers use the same signed-byte
format and shared public test vectors in
`packages/protocol/owner-job-v1-vectors.json`. These exercise valid Unicode,
malformed payloads, altered signatures, duplicate nested fields, numeric
representations, recipient binding and profile checks. Native tool availability
remains platform-specific. The Rust verifier is not a replay ledger or job gate.

Before activation: protected key and ledger
provisioning, independently operated signing UI, full dispatch integration
(including cancellation and helper IPC), exact tool/profile/arguments checks,
fail-closed installation and upgrade, replay across restart, genuine hostile
controller test, OS privilege isolation and signed Agent/helper artifacts.
The owner must be able to revoke signing authority locally. Unrestricted root
execution is still capable of defeating local security after authorization:
do not confuse a signed approval with a sandbox. This protocol is not a
guarantee against a compromised endpoint or signer.
