# ChatGPT

Previous remote acceptance is recorded below. Recheck each release on desktop and mobile.

CommandCore treats ChatGPT as one MCP client, not as an architectural dependency.

## Install the official ChatGPT plugin (hosted service)

[Install CommandCore in ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917). The pre-v1 plugin is published in the ChatGPT directory. Connect it to your CommandCore account, approve the intended access, and ask it to list your authorized devices. Add and approve a device through the CommandCore Workspace if you have not enrolled one yet.

Use the published plugin for everyday tasks on the hosted service. Availability depends on your ChatGPT account and workspace settings. The custom MCP setup below remains available for development, self-hosted deployments and compatible clients.

## Custom MCP endpoint

Connect ChatGPT to the deployment's HTTPS MCP resource:

~~~text
https://commandcore.example.com/mcp
~~~

The deployment must expose valid OAuth protected-resource metadata and use an
OAuth/OIDC provider compatible with the client flow.

## Logo and duplicate development connections

The server advertises its square PNG icon in MCP `serverInfo` for the
2025-11-25 initialization and 2026-07-28 discovery protocols. Both `/mcp` and
`/mcp/core` use the same icon. Older initialization versions retain their
existing response shape. Icon URLs use the configured public base URL and a
content version, and can be fetched without device or account access.

Rendering or caching this icon is controlled by the client; an existing
ChatGPT development connection is not guaranteed to update its directory icon.
Refresh its tools after deploying, then verify the displayed icon. If publishing
a plugin package, use the current-octopus raster icon `apps/web/commandcore-icon.png` for its `logo` and
`composerIcon` metadata or upload it through the developer dashboard.

Use the published plugin for everyday hosted-service tasks; use a separately configured development connection for testing. For custom MCP connections, prefer `/mcp/core` where the daily tool surface suffices. Keep the full `/mcp` connection only when its additional tools are needed.
OAuth acceptance-test connections should have an explicit test label. Remove
them only after confirming they are no longer needed; the server cannot delete
client-side connection records.

## Authorization

Start with the smallest useful scopes:

~~~text
commandcore:read
commandcore:standard
offline_access
~~~

Do not grant commandcore:full or administrative authority unless the deployment,
device-local policy, and intended client workflow all require it.

The effective device authority is still capped by the explicit account-to-device
grant and the device-local ceiling.

## Acceptance evidence

The project has validated the following through a real ChatGPT conversation using
OAuth and the remote MCP endpoint:

- authenticated identity inspection;
- devices.list;
- devices.select;
- system.info;
- filesystem read;
- STANDARD shell execution on an explicitly selected device.

That acceptance proves the CommandCore path, not every ChatGPT account, plan,
workspace policy, platform, or future product configuration. Client capabilities
can change independently of CommandCore.

## Validation checklist for a new deployment

1. Connect the remote MCP endpoint.
2. Complete OAuth login.
3. Verify auth.whoami shows only intended scopes and grants.
4. Run devices.list.
5. Select a non-critical test device.
6. Run system.info.
7. Read a harmless file such as /etc/hostname on Linux.
8. If STANDARD is intended, run a harmless command such as hostname.
9. Confirm audit records identify the account, device, and execution.
10. Revoke the device grant and verify access is denied.

Never use production FULL_CONTROL as the first integration test.


## Live progress and release checks

For multi-step tasks, call `commandcore.watch` once before the first device
action. Keep the returned task ID for `commandcore.finish` after the last action.
The server associates calls through verified conversation context. If the host
cannot supply that context, keep the authorized tool results and report progress
in chat. Never use the account feed as a substitute or replay a command to
recover a missing card. A single command can use `shell.exec` directly.

The host controls placement and may still mount a tool's static template.
Refresh tool discovery after deployment. Check both the first step and the final
summary, including switching apps, collapsing a terminal during updates, and
reopening a long conversation. Record the client build, model, viewport and
observed card timing. Use a fresh test account to connect, list devices,
disconnect and reconnect on desktop and Android. Confirm that a completed
task stays quiet when restored. Browser fixtures cover bridge behavior only.
