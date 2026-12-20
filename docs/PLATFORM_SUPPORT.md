# Platform support

Support claims require runtime acceptance, not compilation alone.

The native Windows elevated-helper implementation is **not yet accepted**.
Rust has a separate `windows-helper-ipc-experimental` feature, disabled in
the default signed Agent, for exercising HMAC-signed JSON frames over a strictly
local Windows named pipe. The Windows CI fixture validates local-only pipe
address rules, signature parity and a non-elevating roundtrip. The runtime
always caps Windows access at STANDARD even when a local fixture reports
otherwise, and Windows helper execution remains unavailable. This is
transport scaffolding, not a Windows privileged service. The experimental
probe gate checks strict signed request shape, freshness, bounded nonce replay
state and HMAC verification, rejects execution/cancellation, and is exercised
by the local-only first-instance pipe fixture. The authentication gate alone
does not establish an OS peer identity or protected DACL. A separate
experimental pipe module now constructs an explicit SYSTEM/Administrators/owner
SID DACL, opens the client with individual rights (no pipe-instance creation),
and checks the connected user token synchronously after reading a request. CI
fixtures exercise a local pipe, signed probe and kernel peer identity; this is not verified
service installation or signed-server authentication. The experimental probe
endpoint continuously reserves its local pipe namespace and reuses a replay
cache across fresh connection handles, enforces
bounded frames and deadlines, and authenticates a reply bound to the original
request. The only positive response is STANDARD and unavailable; no elevated
operation or production service installation is enabled. An opt-in CI-only
example exercises actual LocalSystem Service Control Manager registration,
start/stop/restart and authenticated probes on a disposable Windows runner,
with a temporary administrator/SYSTEM-writable directory. The next gate
runs the authenticated probe under two actual disposable standard-user
tokens, tests denial of executable/key/policy writes, verifies foreign key
read denial and independently tests kernel pipe ACL denial even when the
foreign fixture receives the disposable key. This is not a signed production
service or elevated-job acceptance test. The SCM fixture also validates its
administrator-owned directory and the owner/key/policy handles, rejects
reparse points, hard-linked files, nonstandard ACLs and unauthorized writes,
and rechecks the explicit local probe opt-in and unchanged key per request.
The disposable service tests live pause, invalid policy/ACL denial,
unexpected key readers and key rotation requiring a service restart. This
fixture uses a distinct probe-only signed candidate manifest with an ephemeral
CI key and checks the copied binary digest before SCM registration. It is not
accepted by the production Agent or Linux helper installers. The disposable
client also checks the expected SCM registration, configured LocalSystem account,
image path and kernel pipe server PID before sending and after reading the
probe. It also queries the actual loaded Win32 image path and retains the
same read-only process handle across the roundtrip, rejecting exited or
substituted processes. The disposable SCM example explicitly grants only the
selected fixture account query-limited and synchronize rights to its own
process object. Actual standard-user tests check denial of process memory,
termination, handle duplication and other mutation rights; the foreign test
account must also be denied query/synchronize access. This fixture-only DACL
is not installed by the default Agent or a production service. This does not
attest loaded binary contents or
establish production service trust. The fixture assumes
a trusted Program Files parent; it is not a general production
installation or filesystem trust validator. During disposable SCM startup, the
experimental fixture also starts only its own fixed child under LocalSystem,
assigns it to a kill-on-close Job Object before resuming, verifies a protected
read, and terminates a deliberately waiting child on timeout. No caller-
supplied command or remote dispatch is enabled. The separate experimental owner-job
primitives verify independently signed recipient, profile, tool and arguments
and consume nonce/execution identity in a bounded durable ledger before any
future dispatch. They require an independently protected local file and are
not wired into live remote dispatch. The disposable SCM startup test uses
a separate ephemeral owner key and fixed-clock signed marker-read vector,
administrator-only request/key/mode/ledger files, and a real restart to
confirm a consumed operation is rejected without repeating its child action. Before support, an
independently signed elevated Windows service, strict named-pipe DACL,
client/peer identity verification, secret ACL and lifecycle/revocation must
be reviewed, implemented and tested on real disposable Windows 11 x64 VMs.
Do not advertise FULL_CONTROL or distribute a Windows helper based on
this feature alone.

Windows at-logon task **registration** is covered by disposable CI. Actual
interactive login/reboot acceptance requires the separately gated
[disposable Windows desktop VM harness](WINDOWS_INTERACTIVE_VM_ACCEPTANCE.md).
The offline harness tests only a harmless task action, **not** real Agent
startup, enrollment, reconnect or upgrade. It refuses Windows 10, Server,
ARM64, 32-bit PowerShell and physical hosts before its Task Scheduler changes;
CI exercises these denials without a desktop VM. A successful platform check
does not prove a virtual machine's identity or substitute for observed
sign-out/sign-in and reboot. Windows remains Preview. A normal Windows installation rejects existing
completed or pending identities pointing at another controller, preserves
those files for explicit migration, and binds fresh connection health to the
expected enrolled device ID. Offline no-enrollment test mode is separate. The Add Device panel checks
`HEAD /install/windows-standard-ready` and displays a one-command PowerShell
installation and a downloadable `.ps1` only when that gate succeeds. The
same endpoint and the legacy `/install/windows` alias refuse an unreviewed
or missing release. Both use the same signed readiness gate. It is independent of
the Linux readiness endpoints.

The feed operator must publish the packaged `windows.ps1`, the independently
signed Windows-only versioned manifest and x64 executable under
`windows/<version>/` (served at `/releases/windows-agent/<version>/`),
and the reviewed
`windows-standard-onboarding.json` pins together with the matching
`windows-standard-acceptance.json` record. The record binds the exact source,
version, manifest and installer digests and all interactive install, enrollment,
logon startup, reconnect, signed update, rollback and uninstall checks. The
record is operator-controlled evidence, not remote attestation; never create
it merely because hosted CI passes. The Windows Standard gate verifies the
signature, same-origin URLs, exact artifact digest, installer pins and
acceptance-record digest. It does not enable or advertise FULL_CONTROL.
The main-only `unsigned-windows-native-candidate.yml` workflow provides the
exact tested, provenance-attested default Windows x64 Agent and unsigned
review metadata. It deliberately does not sign or publish a release, create
the acceptance record, or enable the experimental elevated helper.
`prepare_windows_release_review.py` creates a source-pinned unsigned manifest
for the independent Windows release namespace from that verified candidate
and the externally reviewed release public key. It never signs or approves
the artifact; the existing offline signing-custody process remains required.


Disposable Windows signed-installer CI additionally verifies negative safety paths:
normal-user repeat installation and attempted `-Upgrade` without the existing
identity/interactive task are rejected, with the signed release binary,
manifest, activation metadata and install marker unchanged. This is **not** an
upgrade success/rollback test; those remain unverified until an isolated
end-to-end Windows installation and interactive Task Scheduler lifecycle pass.

The same disposable Windows native-installer CI fixture also fetches a locally
served manifest whose Ed25519 signature no longer matches its contents and a
modified verifier binary whose SHA-256 no longer matches the packaged pin.
Both must be rejected before creating any Agent installation or identity state;
these tests cover **integrity fail-closed behavior**, not a successful version
upgrade or post-activation rollback.

A separate disposable Windows CI transaction test signs a **newer** release
manifest and runs the actual packaged upgrade under a normal user, but replaces
only Task Scheduler API calls with scoped test doubles that deliberately fail
registration. It asserts that the old activation bytes, old executable and
manifest, original launcher bytes and saved task definition are restored and
that the attempted release directory is removed. This is **simulated task
failure with a real signature and installer**, not positive Task Scheduler,
authenticated reconnect or a production-ready Windows upgrade claim.

The Windows signed-installer disposable CI fixture also runs twelve **unowned
Scheduled Task rejection** scenarios: missing task, unrelated description,
different principal, elevated run level, password logon type, different
at-logon trigger identity, unrelated action, an extra action, an extra trigger,
a prefixed launcher command, a suffixed command, and a task spoofing a foreign
inherited `USERNAME` value. The actual packaged upgrade entrypoint requires
the **exact installed launcher arguments** and derives ownership exclusively
from the authenticated Windows token before task export or mutation, while
preserving Agent activation, executable, manifest, launcher, marker and identity
state. The positive signed-upgrade test also uses a mismatched inherited
`USERNAME` to prove normal-user upgrades are not incorrectly denied.
Task APIs are mocked inside the disposable test process; a real interactive
Windows desktop is still required for positive end-user lifecycle acceptance.

The disposable normal-user Windows signed-install fixture also exercises
`install/uninstall-windows.ps1`: seven unexpected/foreign task configurations
must be rejected before any task/filesystem mutation; the matching owned task
is **mocked**, while real signed installation files are removed. Identity state
is intentionally preserved for explicit panel revocation (verified with a
harmless local test sentinel, not an enrolled device secret). A further disposable Windows standard-user CI gate registers a **real**
`Interactive` / `Limited` at-logon Scheduled Task for the freshly signed
no-enroll Agent installation, then invokes the real uninstaller. It requires
actual Scheduler removal, managed-file deletion and preservation of a
harmless identity sentinel. The task is never run, and no GUI login or reboot
occurs; those remain separate external interactive-VM acceptance gates.
Real Task Scheduler logon/startup, live revocation and reboot still require
external interactive VM acceptance.

The hosted Windows standard-user CI preflight uses a **bounded PowerShell
credential worker** with a longer outer watchdog to accommodate slow temporary
account-profile initialization. If that watchdog fires, the runner terminates
the driver process tree and attempts removal of only the newly generated CI
account and its recognized, limited test task. Cleanup refuses accounts with
an unrelated description and tasks with an unexpected owner/action; a separate
Windows CI probe checks both rejection and successful disposable-account
removal. The local HTTPS fixtures likewise attempt to remove their temporary
root CA even if certificate installation times out; cleanup failures fail CI.
These safeguards reduce CI flakiness and residue but do **not** substitute
for real Windows desktop login/reboot acceptance.

Disposable Windows CI also tests the **positive signed version-selection upgrade**
on the actual packaged installer and a freshly signed newer manifest. The existing
version must remain intact; the new version is activated, runnable and represented
in the installation metadata. Scheduled Task changes and healthy Agent connection
are synthetic test doubles, clearly **not** proof of a real connected Agent or
end-user Windows upgrade. Real authenticated upgrade, GUI logon/reboot, reconnect,
revocation and external-VM acceptance are still pending.

| Platform / component | Status | Evidence / limits |
|---|---|---|
| Linux Python Agent | Supported reference | Core filesystem/shell/process/system/transfer/Git, reconnect, helper, update regression |
| Linux x86_64 Rust Agent | Supported candidate | fmt/Clippy/tests/release build, core parity, reconnect, signed lifecycle |
| Linux ARM64 Rust Agent | Supported candidate | Native runtime/core/reconnect acceptance plus signed artifact validation |
| Linux signed user installer | Supported candidate | Integrity verification, enrollment, systemd lifecycle, rollback acceptance |
| Windows Python Agent | Preview | Enrollment and core runtime work exists; complete release lifecycle remains gated |
| Windows Rust Agent/helper | Preview / incomplete | Do not advertise FULL_CONTROL until real privileged-helper acceptance passes |
| macOS Rust Agent (arm64 & x86_64) | Preview (CI candidate) | User-level `LaunchAgent` installer (`install/macos.sh`), `STANDARD` ceiling only; unsigned GitHub Actions ARM64/Intel CI candidate (no signed feed, notarization, or `LaunchDaemon` helper yet) |
| Android Agent (Kotlin APK) | Preview (verified live on Android 9+) | Ed25519 Agent Protocol v1 conformance, device-initiated enrollment, sandboxed `fs.*` + `system.info`/`system.metrics` (including battery), `STANDARD` / `READ_ONLY` ceiling (`shell` disabled, no root) |
| iOS / iPadOS Agent (SwiftPM / SwiftUI) | Preview (CI candidate) | Pure-Swift `CryptoKit` Ed25519 Agent Protocol v1 verified on `macos-latest` CI, sandboxed `fs.*` + `system.info`/`system.metrics`, `STANDARD` / `READ_ONLY` ceiling (foreground companion; TestFlight/App Store requires Apple Developer signing) |
| Docker / NAS / Raspberry Pi Agent | Preview (CI candidate) | Non-root (`UID 10001`) multi-stage Rust container (`agent/docker/`) for Synology, QNAP, TrueNAS, Unraid, Raspberry Pi, and homelab hosts; `STANDARD` ceiling inside mounted workspace |
| Interactive desktop control | Experimental | Requires a real interactive user session; disabled by default |
| Managed Browser | Linux deployment candidate | Provisioned isolated workers; public research and private human control; see Browser guide (retired pre-V1) |

## Device control & capability matrix

| Platform | Telemetry & metrics | Filesystem | Shell & processes | Git | Docker / services | Desktop GUI | Max ceiling |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Linux (x86_64 / ARM64)** | Yes | Full (user/scoped) | Yes | Yes | Yes (with helper) | When GUI active | `FULL_CONTROL` |
| **Windows (x64)** | Yes | Full (user/scoped) | PowerShell & processes | Yes | Services (when prepared) | When GUI active | `STANDARD` / `FULL_CONTROL`* |
| **macOS (ARM64 / Intel)** | Yes | Full (user) | Yes | Yes | No (`LaunchAgent` only) | Planned | `STANDARD` |
| **Docker / NAS / Raspberry Pi** | Yes | Mounted `/workspace` | Scoped in container | Yes | Disabled by default | No | `STANDARD` |
| **Android (8.0+)** | Yes (+ battery) | App sandbox (`fs.*`) | No (no root) | No | No | No | `STANDARD` |
| **iOS / iPadOS (15+)** | Yes (+ battery) | App sandbox (`fs.*`) | No | No | No | No | `STANDARD` |

*\*Windows `FULL_CONTROL` remains gated on interactive VM acceptance.*

## Capability advertisement

The Agent must advertise what the actual running environment can do. A headless
or service session must not claim screen, mouse, keyboard, or clipboard control.

Feature flags do not convert an experimental capability into a supported release
claim.

## Release rule

A platform moves to Supported only after:

- clean installation;
- restart/reboot lifecycle where relevant;
- reconnect after server/transport interruption;
- core operation matrix;
- revocation;
- update and rollback when distributed through the signed installer;
- security-boundary tests;
- documented uninstall/recovery;
- CI plus at least one real runtime acceptance environment.
