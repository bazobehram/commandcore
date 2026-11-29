# Internal owner-job relay pilot

The internal `ToolService.relay_owner_job` is not an MCP tool or a public HTTP
route. It accepts only a verified OAuth FULL scope principal, exact owned
online device, effective FULL_CONTROL and the explicit helper gate capability.
It parses bounded envelope routing fields, not signature authority. Version 1
pilot uses the configured public base URL as audience, canonical UUIDv4 device
and execution IDs, and four existing helper tools (`fs.read`, `fs.write`,
`shell.exec`, `process.start`). Shell timeout is signed explicitly and limited
to the existing short MCP ceiling. No scope, tool discovery or UI changes.

Only the unchanged envelope is forwarded to the existing agent gateway, along
with matching operation bytes decoded for routing. Existing local helper is
responsible for signature, recipient, exact argument and atomic replay checks.
A new helper refuses envelopes when local authorization is absent, even if the
controller cached an earlier capability. Old agents/helpers do not offer this
guarantee; capability advertising by itself is not attestation. The pilot must
not be activated for old or unverified installed releases. A signed job ID is
reserved by the existing global job primary key before transport; duplicates
cannot overwrite another pending job. Rejected/expired/disconnected jobs must
use a fresh owner approval, not retry the old ID. Activity and job history do
not persist the envelope or signature. The controller does not own a signing key.

The controller is only an untrusted relay; it may deny service or falsify its
own records. The independent owner signing workflow, signed release and local
provisioning, ordinary-user isolation, capacity/clock policy and real hostile
controller acceptance remain necessary. Do not expose a new route or change
production configuration until the actual product flow and old-agent fallback
are independently verified.
