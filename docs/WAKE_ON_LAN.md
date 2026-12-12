# Wake-on-LAN from the Workspace

CommandCore can send a Wake-on-LAN (WoL) magic packet from an **online,
owner-controlled** Linux or Windows Agent to another enrolled device, even when
the target Agent is offline. This does not require the target to accept a
command while sleeping, and does not power on unsupported hardware.

## Configure

Open a device in **Workspace → Hardware → Wake this device** and provide:

- The Ethernet adapter's MAC address (for example, 02:11:22:33:44:55).
- An online Linux or Windows device on the same local network to act as relay.
- The network broadcast address. Use the subnet broadcast (for example,
  192.168.1.255 for a /24 LAN); 255.255.255.255 may work on simpler networks.

Click **Save wake settings**. Configuration is restricted to the target registry owner and designated device
managers. Only they can view saved parameters via MCP device metadata.

When the target is offline, the device header offers **Wake device**.
CommandCore checks that the relay is online, owned by the same account, and
permits shell.exec at its effective permission profile. It sends three UDP
magic packets through the relay on port 9. The Workspace then observes the
target's normal Agent reconnection. A successful send does not guarantee wake-up.

### Requirements and limitations

- Hardware, firmware, NIC power state, and OS must support WoL in the target's
  selected sleep/power state. Normal ping does not wake a machine.
- An online relay on the same LAN is necessary. A cloud CommandCore server
  cannot send into an arbitrary private LAN by itself.
- Linux relays currently require Python 3; Windows relays require PowerShell.
- The target and relay must both be explicitly managed by the signed-in account
  (or registry-owned directly), with an active Standard-or-higher relay grant.
- Invalid MAC addresses, public/unicast destinations, revoked devices, and
  relay devices outside the owner account are rejected.
- WoL is not synonymous with remote shutdown, sleep, RTC wake, or power-on from
  a complete shutdown; these remain platform-specific behaviors.
- Configuration changes and sends are audited. No new Agent binary is required.

## API

- GET /api/devices/{id}/wake-config — owner-only configuration.
- PUT /api/devices/{id}/wake-config — save mac_address, relay_device_id
  and broadcast_address.
- DELETE /api/devices/{id}/wake-config — remove configuration.
- POST /api/devices/{id}/wake — send through the saved relay; returns
  state: wake_packet_sent, not confirmation of the target power state.

All endpoints use the existing authenticated Workspace API authorization,
origin checks, and standard device ownership boundaries.

## Device sleep and agent access

CommandCore exposes the same account-scoped power operations in the Workspace
and MCP. Devices report **Online** while connected, **Suspended** only after a
recent, explicitly scheduled sleep followed by Agent disconnection, and
**Offline** for an unexplained disconnect. Suspended reflects an expected power
state, not a physical hardware measurement.

- `devices.wake` and `POST /api/devices/{id}/wake`: send a magic packet via the
  saved, authorized, online relay. The result is `wake_packet_sent`, **not** a
  claim that the device has booted. Observe reconnection via `devices.info`.
- `devices.suspend` and `POST /api/devices/{id}/suspend`: require explicit
  confirmation, effective `FULL_CONTROL`, an online source of wake packets,
  and no active work. A dry run tests readiness without sleeping the machine.
  Supported manual targets currently include Linux and Windows.
- `devices.power_policy` and `GET/PUT /api/devices/{id}/power-policy`:
  read or change automatic inactivity-based suspend. Defaults to **off** for
  every new or existing device. The supported interval is **15–240 minutes**;
  the suggested interval is 30 minutes.

When an MCP operation targets a configured but disconnected device, CommandCore
may initiate a wake request. It **does not execute the original operation**
until an Agent reconnects. MCP callers should poll `devices.info` and retry
the original operation once the target is online. This avoids an operation being
run after the client has timed out.

### Safety limits for automatic suspend

Automatic inactivity-based suspend currently supports **Linux targets only**.
It requires an explicit owner/manager opt-in, a recorded reconnect shortly
after a prior wake request, a configured authorized relay, and effective
`FULL_CONTROL`. Before sleeping, the server checks for recent CommandCore jobs
and queries the target for common active services, containers, sessions,
inhibitors, CPU load, and long-running workloads. Unknown or failing checks
block sleep. This is conservative screening, not a universal guarantee that
all background work has finished. Hosts running production services should
leave the policy disabled unless they have verified their own readiness.

The central CommandCore server coordinates authorization and state, but cannot
send layer-2 Wake-on-LAN packets into an unrelated private network. The wake
relay must remain reachable and capable of reaching the sleeping device's LAN.
Neither a successful packet send nor the saved state proves a machine can wake
from every hardware power state.

## Automatic wake discovery (v9)

When a newly enrolled or existing device is online, CommandCore can inspect
its local network interfaces without altering host networking or power state.
It looks for an online Linux/Windows relay managed by the same authenticated
user with a current STANDARD+ command grant. Background probes are throttled.

- The Hardware panel runs discovery on first visit and offers Detect automatically.
- A background enrollment/online monitor attempts discovery of unconfigured
  devices with a rate limit.
- One unique eligible physical Ethernet target and authorized online relay (Ethernet or Wi-Fi) saves MAC/broadcast/relay automatically.
- Zero or several paths leave settings unset, with an Advanced manual fallback.
- Cross-account comparisons are prohibited even for identical private subnets.
- A matching subnet is not proof of a shared Layer-2 LAN or working hardware wake.
- Discovery sends no wake packets, changes no power states, and never enables
  automatic suspend. Real suspend/wake/Agent reconnection must be verified
  before unattended sleep is enabled.

Panel API: POST /api/devices/{id}/wake-discover.
MCP tool: devices.discover_wake.
Both require authenticated, authorized device management and STANDARD+
execution capability on the Agent doing read-only network inspection.

The feature is generic for all eligible accounts, not bound to a named host,
domain, MAC address, or LAN. Unsupported networks retain manual configuration.
