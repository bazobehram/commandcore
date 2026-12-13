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
devices.power_policy (read wake status; legacy disable-only compatibility).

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
test clears earlier wake evidence until a new verified reconnect. A successful
Agent reconnect before the deadline after a recorded network wake is evidence of availability, not
hardware-level proof of the wake source.

These command-generation and state-machine paths are covered by software
tests; real Linux and Windows firmware/driver acceptance remains required.

## Operating-system-managed sleep

CommandCore does not schedule inactivity sleep or configure operating-system
power plans. Existing scheduler opt-ins are cleared on upgrade, and requests
to enable the retired scheduler are rejected. Users configure automatic sleep
using native OS settings. Manual suspend and guarded wake validation remain
explicit actions. OS-initiated sleep may appear as offline until the Agent
reconnects; authorized Wake-on-demand also works for configured offline targets.
An authenticated reconnect is availability evidence, not proof of hardware wake
source. The Agent requests temporary native sleep protection during active work.
Linux uses a logind sleep inhibitor; Windows uses a dedicated native thread
with a system-required execution state. Foreground work and managed process
lifetimes own separate guards, released on completion or cancellation. Routine
status polling and explicit reboot/shutdown do not acquire guards. If the OS
does not provide or authorize a native request, the Agent logs the limitation
and continues under OS policy rather than changing power settings. Explicit
user sleep, firmware and critical battery events can override protection;
hardware acceptance is still required.
The existing MCP tool name and input schema are retained for compatibility;
its title and description are updated in the approved contract snapshot to
reflect the retired scheduler. Refresh the plugin metadata after deployment
and verify the live tool registry as described in MCP_RELEASE_POLICY.md.

## API

POST /api/devices/{id}/wake
POST /api/devices/{id}/suspend — confirm, optional dry_run and recovery_seconds
GET /api/devices/{id}/power-policy
PUT /api/devices/{id}/power-policy — legacy disable-only compatibility

No device is automatically suspended by feature deployment alone. All
authorization and audit boundaries apply equally to panel and MCP requests.
