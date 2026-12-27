# Installation

CommandCore separates server deployment from device Agent installation.

The server and agent may run on the same Linux machine or on different machines.
Each managed computer needs its own enrolled agent; starting the server does not
automatically install one. See [installation readiness](INSTALLATION_READINESS.md)
for supported platforms and remaining release work.

## Linux Agent

A deployment can expose a signed installer at:

~~~bash
curl -fsSL https://commandcore.example.com/install/linux | sh -s -- --server https://commandcore.example.com
~~~

Replace the example host with the CommandCore deployment.

This command requires an operator-published signed feed and a generated installer
with a pinned verification key. Default Compose does not publish either endpoint;
404 means the feed has not been published, not that installation should bypass
verification. Follow [release-feed setup](RELEASE_DOWNLOADS.md#publish-a-deployment-feed).
Pass `--server` even when downloading from your own server.

The current native Linux installer requires x86_64 or ARM64, glibc 2.36 or newer,
curl 8.4 or newer, Python 3, and OpenSSL with Ed25519 support. The default service
workflow also needs a working systemd user manager. Check these prerequisites
before choosing a distribution; Linux support does not cover every distribution.

In the Workspace choose Linux, copy the installer command and run it as your
regular user. It uses curl or wget to download the signed installer wrapper;
the wrapper checks prerequisites and, on an interactive Debian/Ubuntu system,
asks for local sudo approval to install only missing tools. Full Control also checks
that the system Python can import its signed-helper verification modules
(packaging and cryptography) and installs only missing distro packages on
Debian/Ubuntu before enrollment. Standard access does not require these modules. For a new Full Control setup,
the installer also prepares the root-owned policy directory with the intended
Agent traversal permission, without changing existing policy files or secrets.
For Full Control, explicitly select Full Control and grant your own account
access in the browser approval. The initial local ceiling is Standard; after
local administrator approval and healthy signed helper detection, the one-time
approved Full Control intent becomes effective automatically. An explicit
Standard or Read Only approval never auto-elevates. If neither
downloader is installed, install curl or wget with your distribution package
manager first. No system Python replacement or manual helper setup is needed
for a supported release. Full Control requires a signed helper matching the exact
architecture and Python minor version. If no compatible helper has been
published, select **Install with Standard access instead** or use the signed
Standard endpoint. Do not change system Python, force an older helper, or
bypass signature verification. Existing Standard devices can later be upgraded
in place through the signed Full Control repair command when a matching
release is published, preserving device identity.


The installer is designed to run as the normal user and to:

- verify the signed release manifest;
- select the correct OS/architecture artifact;
- verify exact artifact hash and size;
- install versioned binaries under the user's data directory;
- preserve device identity across upgrades;
- configure a systemd user service;
- enable boot persistence where supported;
- verify fresh connected health after activation;
- roll back automatically when activation fails.

The default installation does not grant FULL_CONTROL.

## Enrollment

After installation, the Agent creates or reuses its local device identity and
starts enrollment.

The operator should:

1. open the enrollment URL;
2. sign in;
3. compare the verification code shown on the device;
4. review device name, platform, architecture, and requested local ceiling;
5. approve or reject;
6. explicitly choose whether the account receives an initial device grant.

Enrollment and operational authorization are separate.

## Upgrade

~~~bash
curl -fsSL https://commandcore.example.com/install/linux | sh -s -- --server https://commandcore.example.com --upgrade
~~~

Upgrade requires a valid existing managed installation and preserves identity.
The previous version remains available for rollback until the new version passes
fresh-health validation.

## Uninstall

~~~bash
curl -fsSL https://commandcore.example.com/install/uninstall-linux | sh
~~~

Uninstall should remove only files/services owned by the managed installation.
Identity may be retained by design so accidental reinstall does not silently
create a different device. Revoke the device from the server when permanent
removal is intended.

## Default Linux paths

Typical user installation paths are under:

~~~text
~/.local/share/commandcore-agent
~/.config/commandcore
~/.local/bin/commandcore-agent
~/.config/systemd/user/commandcore-agent.service
~~~

Exact paths are recorded in managed installation metadata.

## FULL_CONTROL

The public normal-user installer does not implicitly enable privileged access.

FULL_CONTROL requires an explicit local privileged-helper installation and a
device-local policy ceiling. See PERMISSIONS.md and SECURITY_MODEL.md.

## Windows

Windows installation remains a preview. Candidate scripts and native code may be
present, but do not treat them as a stable supported installer until the platform
matrix records full real-runtime install/reboot/reconnect/update/rollback
acceptance.

## Source/development installation

Developers can install directly from the repository:

~~~bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt -e . -e ./agent
~~~

This is not the same trust path as the signed end-user Agent installer.

### Source agent evaluation (Linux)

When no signed feed is available, a technical operator can run the Python reference
agent from a reviewed checkout. Requires Python 3.11 or newer and an already
configured server with a working operator login. Run as the normal device user:

~~~bash
python3 -m venv .venv-agent
. .venv-agent/bin/activate
python -m pip install ./agent
commandcore-agent enroll https://commandcore.example.com --name my-linux-pc
commandcore-agent run
~~~

Open the review URL printed by enrollment, sign in, compare the verification code,
and approve the device. Explicitly select an initial account grant if that account
should operate the device. Enrollment alone is not a grant. Replace the host and
device name with your own values.

This foreground evaluation does not create a service, enable boot persistence,
or configure signed updates. Keep the terminal open while evaluating. Preserve
the device identity; do not overwrite it to troubleshoot authentication. Use
`commandcore-agent status` to inspect the enrolled configuration. For a managed
installation, complete the signed feed and platform lifecycle acceptance first.


## Bringing an existing Private Linux Agent onto Public without overwriting it

A machine already running CommandCore for one controller is **not** a fresh
installation. The normal Public one-command flow uses the same default
`~/.config/commandcore/agent.json`, managed Agent location and
`commandcore-agent.service` as the existing Agent. Do **not** run it unmodified
in that same Linux user account.

On the Public Workspace Add Device screen, select **Linux** and then
**This Linux account already runs a Private CommandCore Agent**. The generated
single command uses the *already published, signed Standard Agent installer*,
but places Public data under dedicated XDG directories, uses
`commandcore-agent-public.service`, and installs a separate executable link.
This is a coexistence stage, not identity migration. It still requires the
ordinary code-based enrollment approval through the real Public account.

For clarity, the command has this structure (use the one copied by your own
Public Workspace, not a command copied from another operator):

~~~bash
XDG_CONFIG_HOME="$HOME/.config/commandcore-public" \
XDG_DATA_HOME="$HOME/.local/share/commandcore-public" \
COMMANDCORE_SYSTEMD_CONFIG_HOME="$HOME/.config" \
COMMANDCORE_AGENT_BIN_DIR="$HOME/.local/share/commandcore-public/bin" \
COMMANDCORE_AGENT_SERVICE_NAME=commandcore-agent-public.service \
bash -o pipefail -c 'curl -fsSL https://commandcore.app/install/linux-standard-ready | bash'
~~~

The current Private identity and its service must remain online while the new
Public identity is approved and tested. The Public grant begins at **STANDARD**,
with the normal server and local ceilings enforced. The **machine-wide**
privileged helper cannot be duplicated under a new XDG path. If the existing
Private helper is an older signed version, **do not overwrite, stop, reconfigure,
or auto-upgrade it** as part of this onboarding command. Full Control requires
a separately reviewed, locally approved signed helper upgrade with an explicit
rollback plan, followed by a live Public permission change in the panel. This
coexistence command deliberately does not claim Full Control.

After approving the new device, verify the separate Public Agent is online and
perform an allowed harmless operation. Test the panel's permission transitions,
taking care never to exceed the local helper ceiling. Only after signed helper
readiness, Public Full Control and actual permissions are verified may you
disable the old Private user service. Reversibility is preserved by retaining
the old Private Agent identity and managed service unchanged during staging.
Do not remove those files or turn off the Private controller merely because a
Public install command exited successfully.

**No production cutover is automatic.** A separate reviewer must confirm the
actual device, account, helper version and lifecycle evidence. Windows remains
Preview until a disposable interactive Windows 11 x64 VM passes the independent
logon/reboot/rollback/uninstall acceptance gate and a signed Windows release
feed is intentionally published.

### Existing signed Linux privileged helper: maintenance upgrade

The separately reviewed local upgrade utility is
`scripts/prepare_linux_helper_upgrade.py`. It is not part of a normal Agent
update and must not be invoked by the remote Agent. It accepts a complete
independently signed helper bundle and offline wheelhouse, the independently
pinned helper release public key, exact newer version, architecture and existing
Agent username. Run a reviewed root-owned copy of the utility and its sibling
verification scripts with an isolated, trusted system Python (`python3 -I`),
from the local administrator terminal. The operator must drain existing work
and prevent new requests during the maintenance window; older helpers do not
provide an authoritative job-drain API. The command explicitly asks for local
upgrade consent.

The utility stages verified wheels in a private root-owned directory, builds
a versioned venv at its final path, and uses a dedicated systemd service drop-in
to select the new helper. It never overwrites the legacy venv or a previously
installed version. It verifies the candidate's authenticated FULL_CONTROL IPC
probe and exact version, and restores the previous service selection on a
caught activation failure. Agent enrollment, local policy, helper key and
server grants are not rewritten. A root-owned rollback record records the
previous service selection before activation. If the machine loses power or
the installer is forcibly killed, automatic rollback is not guaranteed:
the local administrator must restore the previous override from that record
(or remove the managed override for the original legacy runtime), reload
systemd, restart the helper and independently verify authenticated readiness.
Do not delete either runtime before acceptance. An unverified rollback requires
local recovery.

This is a locally authorized upgrade candidate, not a claim that the published
helper feed or automatic distribution supports the new release yet.
