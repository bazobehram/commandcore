# Operating-system power management

CommandCore does not provide a dedicated suspend, Wake-on-LAN, wake discovery,
automatic inactivity scheduler, or hardware recovery timer. Use the operating
system's native power settings. A sleeping or disconnected device is offline;
the Agent reconnects when the operating system and network are available.
Ordinary authorized tools retain their existing permission boundaries and
offline errors. CommandCore does not automatically wake a device.

Active Agent work requests temporary native sleep protection when supported
and authorized by the operating system. This is task-lifetime protection,
not a persistent power policy or a guarantee against sleep.

The four experimental MCP tools devices.suspend, devices.wake,
devices.discover_wake, and devices.power_policy and their dedicated Workspace
controls and HTTP routes are retired. Existing clients must rediscover tools
after the coordinated release. Numbered database migrations remain intact for
backup and rollback compatibility; legacy power tables are inert in the new
runtime, and previously suspended devices are normalized to offline.
