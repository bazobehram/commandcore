# Independent mobile approval review preview — test-only

This is a separate prototype, not part of the production Workspace, not an
approval authority, and never served by the hosted controller. The fixture
tests exercise exact human-readable signed bytes, pinned recipient, expiry,
and one-shot envelope generation with a fresh ephemeral demo key. It never
stores, imports or uses a real owner's key, calls the network or executes an
operation.

Run protocol tests with `node --test review.test.mjs`. A separately signed
independent mobile signer distribution, step-up human authentication, protected
key storage, OAuth PKCE and paired recipient provisioning remain required
before a real owner key or production relay may be used. Do not put the signer
key in the managed Android Agent or a controller-served page.

Serve this folder only on a disposable loopback static server to inspect index.html; no production route is included. The demo uses the fixed synthetic recipient and ephemeral key and cannot dispatch a job. Real owner key provisioning, biometric/PIN or other step-up authentication, signed app distribution, independent OAuth and physical-device tests remain release gates.
