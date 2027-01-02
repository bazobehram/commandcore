# Independent Android owner approval companion (disposable pilot)

Separate application ID `app.commandcore.ownerapproval`, Android 11+.
It has no Internet permission, no Agent service, no shared UID, no external
request intent, no backup, and no controller-supplied web UI. The canonical
CommandCore mark is packaged locally. Do not install a debug or unsigned
candidate as a trusted owner signer.

The pilot allows a human to independently enter the trusted device UUID
and HTTPS controller origin, create an Ed25519 key, export only the public
key, paste the exact queued proposal, inspect the exact escaped signed
payload, and confirm one bounded operation using its secure Android lock-screen credential
(PIN, pattern, or password), or strong biometrics when enrolled.
The signer does not dispatch it. The source also includes a strict review-link
binding primitive for a future authenticated native transport: exact paired
HTTPS origin, canonical execution UUID, fixed API paths, and equality of the
returned proposal ID before generating review bytes. It does not register an
App Link, request Internet access, or accept an OAuth callback. The resulting one-use envelope is valid
for at most 60 seconds and must be relayed through the independent approver
client. Local Deny clears the review; server denial remains a distinct request.

The 32-byte seed is AES-256-GCM wrapped with an Android Keystore key that
requires hardware-enforced authentication for each use. New pairings support
secure device credentials alone, or credentials plus strong biometrics when
enrolled. Existing biometric-only keys keep their original policy; no key is
silently broadened or re-paired. Devices without a secure lock-screen credential
or hardware-enforced per-use authentication are unsupported. Pairing pins are authenticated
as associated data. The seed is decrypted only after successful per-use authentication,
used in the isolated application process, and the caller's seed buffer is
cleared. This is not hardware-resident Ed25519 signing; the crypto provider
may retain temporary copies in process memory. Rooted/compromised phones
are outside the trust model. The approval key must never be provisioned on an
AI-managed phone. Revoke the key in the helper policy before recovery or
re-pairing; the app cannot revoke remote helper trust on its own.

Run from `agent/android`:

    gradle :ownerapproval:testDebugUnitTest :ownerapproval:assembleDebug --no-daemon

The pinned Android candidate CI compiles and tests the separate module but
**does not publish the companion**. Release signing with a distinct identity,
physical Android hardware acceptance including a phone without configured
biometrics and cancellation/background/replay tests, user-authenticated independent OAuth
PKCE transport, durable request state, revocation, and a signed disposable
Linux helper end-to-end test are all required before a release with actual
admin approval. Existing operating-system and account permission limits remain
unchanged.

The standalone `ApprovalPkce` protocol candidate pins separately provisioned HTTPS issuer, authorization and token endpoints, exact registered HTTPS callback and target, uses S256 and random state, requests only `commandcore:owner-approval`, consumes a matching callback once, and bounds the exchange lifetime. It does not launch a system browser, exchange a token, register an OAuth client, accept an external intent, or enable network permissions. Native transport must be wired and verified separately with the independently signed companion. Do not pass credentials to the MCP requester or to the managed device.

A narrow native `ApprovalTransport` candidate exchanges a single-use PKCE form with its pinned issuer endpoint, holds the short-lived approval-only bearer in memory, and binds its use to the independently registered callback origin (which must be the paired controller origin). It uses default HTTPS certificate verification, disables redirects, bounds JSON, rejects broad/malformed token responses, checks exact ReviewLink plus signed bytes, and consumes the locally signed review before a single submission attempt. An HTTP acknowledgement is not an execution result; timeout or failure is unconfirmed, never automatically retry. Fake HTTPS connection tests cover origin, token scope, proposal substitution, expiry and send-once behavior. The offline app still has no INTERNET permission or callback registration; native UI and real independent client provisioning remain acceptance prerequisites.

The pure `ApprovalSession` candidate connects independently paired link/configuration, a one-use browser callback, credential exchange, exact fetched review, deliberate authentication initiation against the unchanged visible payload, and a single signed-envelope submission. Cancelling before submission discards credentials and review; once submission begins, cancellation/failure is unconfirmed and requires requester status, never another send. This session is not wired to the Activity and does not sign, register an App Link, or prove human consent. The hardware-backed Vault and signed helper remain mandatory. Synthetic fixture tests exercise normal state transitions, mismatched callbacks/config/display, cancellation, expiry and ambiguous submission.

## Disposable physical hardware acceptance APK

The isolated `lab` build has application ID `app.commandcore.ownerapproval.lab`.
It uses the same Activity, Vault and exact-byte Review signing flow, but is
restricted to a fixed synthetic recipient and reserved .invalid origin; no
network, real command, arbitrary pasted proposal, or exported envelope/key
is available in the lab UI. Its new pairing intentionally selects the
device credential alone, even on a phone that has biometrics. This validates
the PIN/pattern/password path without changing phone biometric settings.

The Android candidate CI builds and signs the lab APK with a fresh disposable
test certificate generated for that run. It verifies the APK signature,
package ID and absence of INTERNET permission, archives only the APK,
certificate report and checksums as a short-lived CI artifact, and never
publishes it as a release or enrolls any key. Uninstall the lab APK after
testing; a later independently signed lab build may require uninstall first.
The ephemeral certificate is **not a release signature**, and the lab
must never be used to provision an owner key in a real helper.

Physical test: install the verified lab artifact on Android 11+ with an
existing secure screen lock, create a test key using the system PIN/pattern/
password, start a test operation, deny, start another and approve once.
The local PASS message verifies the exact signature against the lab public
key; no network or command execution is possible. Cancel/back out of the
system credential prompt and background the app during review; no signature
should be produced. Repeated approval must require a new review and fresh
system authentication. A failure on the phone is evidence to investigate,
not grounds to relax hardware authentication. This is a physical signer
acceptance only; independently registered OAuth/App Link, real requester
and helper integration, release signing and platform acceptance remain distinct.
