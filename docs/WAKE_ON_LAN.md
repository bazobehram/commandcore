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
