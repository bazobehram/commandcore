# Device Lab: signed Linux onboarding

Open GitHub Actions → **Device Lab - signed Linux onboarding** after this
workflow lands. It runs on relevant pull requests and main changes. This is
a separate, stricter gate from the basic native-agent lifecycle matrix.

| Hosted environment | Signed installer test |
|---|---|
| Ubuntu 24.04 x64 and ARM64 | Install, enroll, exercise permissions, revoke, remove user identity, re-enroll |
| Ubuntu 26.04 x64 and ARM64 | Same |
| Ubuntu 22.04 x64 and ARM64 | Must fail closed before installation: current installer requires glibc >= 2.36 |

The four positive jobs build the actual candidate Agent from the tested
commit, generate a temporary Ed25519 signing key, and run the actual
`install/linux.sh` as a normal user with an isolated home. The isolated
loopback server and JWT/JWKS fixture exercise the normal one-time device
code and account approval protocol, including a wrong code, unrelated
reviewer, lost claim response and consumed credential. MCP checks cover
STANDARD, READ_ONLY, denial of FULL_CONTROL without a helper, real
operations, reconnection and revocation. The real user uninstaller removes
the isolated bin, installation and identity. A second normal install and
approval must create a new identity and reconnect; cleanup revokes it again.

The workflow emits a versioned JSON evidence artifact per hosted target
with exact commit, observed OS/CPU, version, installer and candidate hashes,
and mandatory checks. Failed or missing evidence is not compatibility.
Ubuntu 22.04 results are explicitly UNSUPPORTED, not passed support.

This is intentionally not a claim that the public HTTPS wrapper, real
identity provider login, interactive sudo/UAC, root helper removal, desktop
GUI, or every physical device works. The hosted environment comes with tools
already installed. The existing clean-image prerequisites workflow and
signed installer integrity/rollback and real systemd CI are separate gates.
Never use Production credentials, personal devices or signing keys here.
