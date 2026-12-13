# CommandCore device power lifecycle

This public, account-scoped feature never assumes a device lives on the
CommandCore production LAN or on a specific named host.

## State and shared control

Online means the Agent is connected. Suspended means an authorized sleep request
preceded a disconnect in a bounded transition window; it is an *expected*
state rather than proof from hardware sensors. Offline means no known planned
sleep transition. The power policy additionally exposes a nullable
`transition_state`: `suspending`, `waking`, or `wake_unconfirmed`.
While a planned sleep is pending, new device commands and premature wake
requests are rejected rather than dispatching work during the transition.
Only a wake attempt made after the current planned sleep can contribute to
wake verification. A reconnect consumes the attempt, including reconnects
observed through authenticated heartbeats.

Workspace and MCP share the backend for devices.wake (send WoL via authorized
online relay), devices.suspend (explicitly schedule sleep), and
devices.power_policy (read/configure opt-in inactivity sleep).

When an MCP command arrives for a known suspended device, CommandCore sends
Wake-on-LAN and responds with device_waking. The AI client should poll
devices.info and retry the command only after the Agent reconnects.
This avoids silently queuing non-idempotent writes and double execution.

## General network support

A public cloud server cannot reliably broadcast WoL packets into arbitrary
private home networks. Users configure an online relay in the target's LAN
or a network able to reach the target. No relay or no authorization means
no wake. This is not tied to the developer's personal computers or Netti.

## Guarded manual wake validation

The Workspace guarded test uses the HTTP suspend endpoint with an optional
`recovery_seconds` value (120–600). The registered MCP suspend contract
remains unchanged; the guarded test is available through Workspace until
a coordinated MCP interface refresh is approved.
Linux uses an unused, enabled RTC alarm; Windows requests an absolute
wake-capable waitable timer and requires the child to acknowledge readiness
before committing suspend. Neither adapter alters persistent OS power policy.
If preparation fails, the guarded request must not intentionally suspend.
The alarm is a best-effort fallback, not a hardware recovery guarantee.
Unsupported platforms or timer policy failures must reject the test.
A reconnect at or near the fallback deadline is recorded as
`fallback_or_late_reconnect`, not new network wake evidence. Starting a guarded
test clears earlier wake evidence and disables automatic sleep until verified
and explicitly enabled again. A successful Agent reconnect before the
deadline after a recorded network wake is evidence of availability, not
hardware-level proof of the wake source.

These command-generation and state-machine paths are covered by software
tests; real Linux and Windows firmware/driver acceptance remains required.

## Optional automatic inactivity sleep

Default OFF. Manual suspend supports Linux and Windows. Automatic sleep currently
supports Linux only and requires:

1. A configured and currently reachable Wake-on-LAN relay.
2. A previously observed successful physical recovery (Agent reconnect after
   the authorized wake).
3. Explicit owner or manager authorization and FULL_CONTROL on the target.
4. An opt-in inactivity interval of 15 to 240 minutes (suggested 30).
5. No recent or active CommandCore jobs or attached user sessions.
6. The local read-only safety probe passing CPU-load, network listener,
   running Docker containers, systemd inhibitor and workload-process checks.

Any unknown, failed, or busy condition blocks automatic sleep. The policy
does not guarantee a server with active applications will ever qualify.
Machines with unreliable firmware sleep/wake should keep it disabled.

The Wake-on-LAN packet is not the same thing as an ordinary ping. Sending
a packet does not establish that the hardware actually woke; only the
subsequent authenticated Agent reconnect verifies online availability.

## API

POST /api/devices/{id}/wake
POST /api/devices/{id}/suspend — confirm, optional dry_run and recovery_seconds
GET /api/devices/{id}/power-policy
PUT /api/devices/{id}/power-policy — enabled, idle_minutes, confirm

No device is automatically suspended by feature deployment alone. All
authorization and audit boundaries apply equally to panel and MCP requests.
