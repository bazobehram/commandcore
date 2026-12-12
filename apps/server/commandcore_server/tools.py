from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from contextvars import ContextVar
from typing import Any

from .collaboration_approval import Approval, ApprovalLedger, action_digest

operation_ui_context = ContextVar("operation_ui_context", default=None)

from .activity import argument_summary, source
from .agent_gateway import AgentManager
from .auth import FULL_SCOPE, STANDARD_SCOPE, scope_allows
from .db import Database
from .execution_timeline import LiveExecutionTimeline
from .live_activity import LiveActivity
from .models import Principal
from .owner_job_relay import parse_routing
from .permissions import allowed, risk_class
from .power import idle_probe_command, suspend_command
from .tool_scope_policy import required_oauth_scope
from .wake import wake_command
from .wake_discovery import matching_paths, network_probe_command, parse_interfaces


def _device_ref_schema() -> dict[str, Any]:
    return {
        "device_id": {
            "type": "string",
            "description": "Explicit immutable CommandCore device ID. Overrides selection_id.",
        },
        "selection_id": {
            "type": "string",
            "description": "Selection handle returned by devices.select.",
        },
    }


def _obj(
    properties: dict[str, Any], required: list[str] | None = None
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "auth.whoami",
        "title": "My identity and access",
        "description": "Show only the verified identity, issuer, OAuth scopes and effective device grants. Never returns credentials.",
        "inputSchema": _obj({}),
    },
    {
        "name": "devices.list",
        "title": "List devices",
        "description": "List devices authorized for the current owner, including online status, immutable ID, platform, capabilities, and permission profile.",
        "inputSchema": _obj({}),
    },
    {
        "name": "devices.info",
        "title": "Device information",
        "description": "Get one device. Pass device_id, selection_id, or device_ref (exact display name/hostname).",
        "inputSchema": _obj({**_device_ref_schema(), "device_ref": {"type": "string"}}),
    },
    {
        "name": "devices.select",
        "title": "Select device",
        "description": "Resolve an exact device ID/name/hostname and mint a logical selection handle. MCP 2026 is stateless, so pass returned selection_id to later tools. Explicit device_id always overrides selection_id.",
        "inputSchema": _obj(
            {
                "device": {
                    "type": "string",
                    "description": "Immutable ID, exact display name, or exact hostname.",
                }
            },
            ["device"],
        ),
    },
    {
        "name": "devices.discover_wake",
        "title": "Automatically discover Wake-on-LAN settings",
        "description": "Read-only network-interface detection on your online device and eligible online relays. Auto-saves only an unambiguous same-manager subnet candidate; does not verify physical wake, suspend the device or enable automatic sleep.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "devices.wake",
        "title": "Wake a suspended or offline device",
        "description": "Send a Wake-on-LAN magic packet through this user's configured, online, authorized relay Agent. Works when the target Agent is offline. Packet sent does not prove the device is awake; call devices.info until it reconnects.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "devices.suspend",
        "title": "Suspend a device",
        "description": "FULL_CONTROL. With confirm=true, schedule system sleep on an online device with an available configured Wake-on-LAN relay. Does not guarantee that the platform will wake; dry_run validates without sleeping.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "confirm": {"type": "boolean"},
                "dry_run": {"type": "boolean"},
                "recovery_seconds": {
                    "type": "integer",
                    "minimum": 120,
                    "maximum": 600,
                    "description": "Optional one-shot local recovery timer for a manual wake test. Fails closed if unavailable.",
                },
            },
            ["confirm"],
        ),
    },
    {
        "name": "devices.power_policy",
        "title": "Read or configure automatic device sleep",
        "description": "FULL_CONTROL required. Read the opt-in sleep policy, or explicitly set enabled and idle_minutes (15-240). Enabling requires confirm=true, a previously observed wake and a configured relay. Automatic sleep is conservative, blocks active local services and workloads, and currently supports Linux only.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "enabled": {"type": "boolean"},
                "idle_minutes": {"type": "integer", "minimum": 15, "maximum": 240},
                "confirm": {"type": "boolean"},
            },
        ),
    },
    {
        "name": "fs.list",
        "title": "List directory",
        "description": "List directory entries on a selected device.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 5000},
            },
            ["path"],
        ),
    },
    {
        "name": "fs.stat",
        "title": "File status",
        "description": "Return file or directory metadata.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "path": {"type": "string"}}, ["path"]
        ),
    },
    {
        "name": "fs.read",
        "title": "Read file",
        "description": "Read a bounded portion of a text or binary file. Binary data is returned base64 when encoding=base64.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "length": {"type": "integer", "minimum": 1, "maximum": 1048576},
                "encoding": {"type": "string", "enum": ["text", "base64"]},
            },
            ["path"],
        ),
    },
    {
        "name": "fs.write",
        "title": "Write file",
        "description": "Write or append text/base64 data using the Agent user's OS privileges. Requires STANDARD or FULL_CONTROL.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "data": {"type": "string"},
                "mode": {"type": "string", "enum": ["rewrite", "append"]},
                "encoding": {"type": "string", "enum": ["text", "base64"]},
                "create_parents": {"type": "boolean"},
            },
            ["path", "data"],
        ),
    },
    {
        "name": "fs.patch",
        "title": "Patch text file",
        "description": "Apply exact search/replace patches to a UTF-8 regular file. Symlinks are refused unless follow_symlinks=true. Fails if a search block is missing or ambiguous unless replace_all=true.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "patches": {
                    "type": "array",
                    "items": _obj(
                        {
                            "search": {"type": "string"},
                            "replace": {"type": "string"},
                            "replace_all": {"type": "boolean"},
                        },
                        ["search", "replace"],
                    ),
                },
                "follow_symlinks": {"type": "boolean"},
            },
            ["path", "patches"],
        ),
    },
    {
        "name": "fs.search",
        "title": "Search files",
        "description": "Search names and optionally UTF-8 text below a root without following symlink directories. On capable Agents, exclude_dirs skips exact directory names (for example target, node_modules, .git); max_file_bytes bounds text scanning. Defaults preserve existing searches; .gitignore is not interpreted.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "root": {"type": "string"},
                "query": {"type": "string"},
                "content": {"type": "boolean"},
                "regex": {"type": "boolean"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 1000},
                "exclude_dirs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 100,
                },
                "max_file_bytes": {"type": "integer", "minimum": 1, "maximum": 2097152},
            },
            ["root", "query"],
        ),
    },
    {
        "name": "fs.copy",
        "title": "Copy file",
        "description": "Copy a file or directory on one device.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "source": {"type": "string"},
                "destination": {"type": "string"},
                "overwrite": {"type": "boolean"},
            },
            ["source", "destination"],
        ),
    },
    {
        "name": "fs.move",
        "title": "Move file",
        "description": "Move or rename a file or directory on one device.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "source": {"type": "string"},
                "destination": {"type": "string"},
                "overwrite": {"type": "boolean"},
            },
            ["source", "destination"],
        ),
    },
    {
        "name": "fs.delete",
        "title": "Delete path",
        "description": "Delete a file or directory. Recursive directory deletion requires recursive=true.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "recursive": {"type": "boolean"},
            },
            ["path"],
        ),
    },
    {
        "name": "shell.exec",
        "title": "Execute shell command",
        "description": "Run SHORT synchronous commands only. OAuth/MCP shell calls default to 8 seconds and cannot request more than 10 seconds; longer commands must use process.start, then process.status/process.output. A rejected long request is not executed. Requires STANDARD/FULL_CONTROL. Never pass secrets in command text.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 3600000},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            ["command"],
        ),
    },
    {
        "name": "process.start",
        "title": "Start managed process",
        "description": "Start a shell command and return a process_id. Native Linux Rust Agents retain bounded job output and reconcile jobs across transport and Agent restarts. Legacy Agents retain output while running. Host reboot ends jobs; it does not automatically resume them.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            ["command"],
        ),
    },
    {
        "name": "process.list",
        "title": "List processes",
        "description": "List OS processes visible to the Agent user. filter is a case-insensitive literal substring, never regex. On capable Linux Agents, contains_any is OR over literals; pid, parent_pid, uid and Linux single-letter state narrow with AND. CPU time is cumulative seconds, RSS is resident host memory, not GPU memory.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "limit": {"type": "integer", "minimum": 1, "maximum": 2000},
                "filter": {"type": "string"},
                "contains_any": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 100,
                },
                "pid": {"type": "integer", "minimum": 1},
                "parent_pid": {"type": "integer", "minimum": 0},
                "uid": {"type": "integer", "minimum": 0},
                "state": {
                    "type": "string",
                    "enum": ["R", "S", "D", "Z", "T", "t", "I"],
                },
            }
        ),
    },
    {
        "name": "process.status",
        "title": "Process status",
        "description": "Inspect a CommandCore-managed process_id or an OS pid.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "process_id": {"type": "string"},
                "pid": {"type": "integer", "minimum": 1},
            }
        ),
    },
    {
        "name": "process.output",
        "title": "Process output",
        "description": "Read captured stdout/stderr for a process started by CommandCore. Existing external OS processes generally do not expose historical stdout and return output_unavailable. New native Linux captures expose per-stream retained/observed bytes, truncated, complete and last_output_at. Legacy truncation is unknown; incomplete capture cannot prove complete output.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "process_id": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1048576},
            },
            ["process_id"],
        ),
    },
    {
        "name": "process.stop",
        "title": "Stop process",
        "description": "Terminate a CommandCore-managed process; may also signal an OS pid when permitted.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "process_id": {"type": "string"},
                "pid": {"type": "integer", "minimum": 1},
                "force": {"type": "boolean"},
            }
        ),
    },
    {
        "name": "system.info",
        "title": "System information",
        "description": "Return hostname, OS, architecture, Python/Agent versions, boot time and hardware summary.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "system.metrics",
        "title": "System metrics",
        "description": "Return current CPU, memory, disk and load metrics. Capable Linux Agents also return health with contextual pressure conditions, Linux PSI, and optional accelerator utilization/memory plus compute PIDs. Unsupported metrics are explicit; unified/GPU memory can overlap host RAM. No automatic cleanup or termination.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "transfer.upload",
        "title": "Upload file",
        "description": "Upload base64 data to a file on the selected device. Phase 1 payloads are bounded by server configuration.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "path": {"type": "string"},
                "data_base64": {"type": "string"},
                "overwrite": {"type": "boolean"},
            },
            ["path", "data_base64"],
        ),
    },
    {
        "name": "transfer.download",
        "title": "Download file",
        "description": "Download a bounded file as base64. For large files a future streaming transfer capability will replace this Phase 1 mechanism.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "path": {"type": "string"}}, ["path"]
        ),
    },
    {
        "name": "git.status",
        "title": "Git status",
        "description": "Return porcelain Git status for a repository without invoking a shell.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "repo": {"type": "string"}}, ["repo"]
        ),
    },
    {
        "name": "git.diff",
        "title": "Git diff",
        "description": "Return a bounded Git diff. Supports staged and path filters.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "repo": {"type": "string"},
                "staged": {"type": "boolean"},
                "paths": {"type": "array", "items": {"type": "string"}},
                "max_bytes": {"type": "integer", "minimum": 1024, "maximum": 1048576},
            },
            ["repo"],
        ),
    },
    {
        "name": "git.log",
        "title": "Git log",
        "description": "Return recent Git commits as structured records.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "repo": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            ["repo"],
        ),
    },
    {
        "name": "git.run",
        "title": "Run Git",
        "description": "Run a Git subcommand using argv (no shell interpolation). Requires STANDARD or FULL_CONTROL.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "repo": {"type": "string"},
                "args": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 600000},
            },
            ["repo", "args"],
        ),
    },
    {
        "name": "docker.ps",
        "title": "List containers",
        "description": "List Docker containers. Docker daemon access is treated as FULL_CONTROL because it is root-equivalent on typical Linux hosts.",
        "inputSchema": _obj({**_device_ref_schema(), "all": {"type": "boolean"}}),
    },
    {
        "name": "docker.inspect",
        "title": "Inspect Docker object",
        "description": "Inspect a Docker container/image/network/volume by ID or name. FULL_CONTROL required.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "object": {"type": "string"}}, ["object"]
        ),
    },
    {
        "name": "docker.logs",
        "title": "Docker logs",
        "description": "Read bounded Docker container logs. FULL_CONTROL required.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "container": {"type": "string"},
                "tail": {"type": "integer", "minimum": 1, "maximum": 10000},
                "timestamps": {"type": "boolean"},
            },
            ["container"],
        ),
    },
    {
        "name": "docker.exec",
        "title": "Docker exec",
        "description": "Execute argv in a running container without shell interpolation. FULL_CONTROL required.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "container": {"type": "string"},
                "argv": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 600000},
            },
            ["container", "argv"],
        ),
    },
    {
        "name": "docker.run",
        "title": "Docker run",
        "description": "Run a Docker container with explicit argv. FULL_CONTROL required and audited.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "image": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "remove": {"type": "boolean"},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 3600000},
            },
            ["image"],
        ),
    },
    {
        "name": "services.manage",
        "title": "Manage system service",
        "description": "FULL_CONTROL Linux service management through the local privileged helper. Supports status/start/stop/restart/reload/enable/disable.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "service": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "start",
                        "stop",
                        "restart",
                        "reload",
                        "enable",
                        "disable",
                    ],
                },
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 600000},
            },
            ["service", "action"],
        ),
    },
    {
        "name": "package.install",
        "title": "Install packages",
        "description": "FULL_CONTROL package installation through the local privileged helper. Package names are passed as argv, not interpolated into a shell command.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "packages": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string"},
                },
                "manager": {
                    "type": "string",
                    "enum": [
                        "auto",
                        "apt-get",
                        "dnf",
                        "yum",
                        "zypper",
                        "pacman",
                        "apk",
                    ],
                },
                "update": {"type": "boolean"},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 3600000},
            },
            ["packages"],
        ),
    },
    {
        "name": "system.reboot",
        "title": "Reboot system",
        "description": "FULL_CONTROL reboot through the local privileged helper. Requires confirm=true. dry_run=true validates the path without rebooting.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "confirm": {"type": "boolean"},
                "dry_run": {"type": "boolean"},
                "delay_seconds": {"type": "integer", "minimum": 0, "maximum": 3600},
            },
            ["confirm"],
        ),
    },
    {
        "name": "system.shutdown",
        "title": "Shutdown system",
        "description": "FULL_CONTROL shutdown through the local privileged helper. Requires confirm=true. dry_run=true validates the path without powering off.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "confirm": {"type": "boolean"},
                "dry_run": {"type": "boolean"},
                "delay_seconds": {"type": "integer", "minimum": 0, "maximum": 3600},
            },
            ["confirm"],
        ),
    },
    {
        "name": "agents.approval.inbox",
        "title": "Pending collaboration approvals",
        "description": "Read-only owner-scoped proposals awaiting authenticated user review. No message content, no approval, and no desktop input. This tool cannot authorize delivery.",
        "inputSchema": _obj(
            {"limit": {"type": "integer", "minimum": 1, "maximum": 30}}
        ),
    },
    {
        "name": "agents.observe",
        "title": "Observe existing agent window",
        "description": "Read-only screenshot and xdotool-root window geometry for an existing X11 window; no conversation identity is inferred and no GUI input occurs.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "window_id": {"type": "string"},
                "expected_title": {"type": "string"},
            },
            ["window_id"],
        ),
    },
    {
        "name": "agents.prepare",
        "title": "Prepare private draft only",
        "description": "Save a private ten-minute one-use draft bound to the exact window title. input_x and input_y are absolute xdotool-root coordinates from agents.observe window_geometry, NOT wmctrl positions. No GUI input or submission occurs. Local human approval and FULL_CONTROL remain required for delivery.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "window_id": {"type": "string"},
                "expected_title": {"type": "string"},
                "text": {"type": "string", "minLength": 1, "maxLength": 4096},
                "input_x": {
                    "type": "integer",
                    "description": "X coordinate in xdotool-root absolute screen coordinates",
                },
                "input_y": {
                    "type": "integer",
                    "description": "Y coordinate in xdotool-root absolute screen coordinates",
                },
                "send_key": {"type": "string", "enum": ["Return", "ctrl+Return"]},
            },
            ["window_id", "expected_title", "text", "input_x", "input_y"],
        ),
    },
    {
        "name": "agents.deliver",
        "title": "Request approval for draft delivery",
        "description": "Requires FULL_CONTROL; opens a native approval dialog on the device. If declined or unattended no message is sent. If approved revalidates window/process identity and attempts one submission. Does not claim an AI reply.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "draft_id": {"type": "string"}}, ["draft_id"]
        ),
    },
    {
        "name": "agents.sessions",
        "title": "Discover existing agent sessions",
        "description": "Read-only inventory of running AI applications and graphical windows; session and conversation identity is not inferred from a process.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "desktop.pause",
        "title": "Yield desktop to human",
        "description": "Block further remote GUI input until the local user resumes via the CommandCore desktop control on the device.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "desktop.focus",
        "title": "Focus desktop window",
        "description": "Activate an existing X11 window using its discovered window ID.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "window_id": {"type": "string"}}, ["window_id"]
        ),
    },
    {
        "name": "mouse.move",
        "title": "Move desktop pointer",
        "description": "Move the native X11 mouse pointer without clicking.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "x": {"type": "integer"},
                "y": {"type": "integer"},
            },
            ["x", "y"],
        ),
    },
    {
        "name": "mouse.scroll",
        "title": "Scroll desktop",
        "description": "Scroll in the active X11 application.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "direction": {
                    "type": "string",
                    "enum": ["up", "down", "left", "right"],
                },
                "steps": {"type": "integer", "minimum": 1, "maximum": 30},
            },
            ["direction"],
        ),
    },
    {
        "name": "mouse.drag",
        "title": "Drag desktop pointer",
        "description": "Drag between two bounded X11 screen coordinates.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "from_x": {"type": "integer"},
                "from_y": {"type": "integer"},
                "to_x": {"type": "integer"},
                "to_y": {"type": "integer"},
                "button": {"type": "string", "enum": ["left", "middle", "right"]},
            },
            ["from_x", "from_y", "to_x", "to_y"],
        ),
    },
    {
        "name": "desktop.windows",
        "title": "List desktop windows",
        "description": "List visible top-level desktop windows when the device has an interactive GUI session.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "screen.capture",
        "title": "Capture screen",
        "description": "Capture the current interactive desktop as PNG/base64. Requires an active desktop session on the target device.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "mouse.click",
        "title": "Click desktop",
        "description": "Move the pointer to absolute screen coordinates and click. Requires STANDARD/FULL_CONTROL and an interactive desktop session.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "button": {"type": "string", "enum": ["left", "middle", "right"]},
                "double": {"type": "boolean"},
            },
            ["x", "y"],
        ),
    },
    {
        "name": "keyboard.type",
        "title": "Type text",
        "description": "Type text into the focused desktop application. Requires STANDARD/FULL_CONTROL.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "text": {"type": "string"}}, ["text"]
        ),
    },
    {
        "name": "keyboard.keypress",
        "title": "Press keys",
        "description": "Send a key or key chord to the focused desktop application.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "keys": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            },
            ["keys"],
        ),
    },
    {
        "name": "clipboard.read",
        "title": "Read clipboard",
        "description": "Read text from the interactive user's clipboard.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "clipboard.write",
        "title": "Write clipboard",
        "description": "Replace the interactive user's clipboard text. Requires STANDARD/FULL_CONTROL.",
        "inputSchema": _obj(
            {**_device_ref_schema(), "text": {"type": "string"}}, ["text"]
        ),
    },
    {
        "name": "agent.update.status",
        "title": "Agent update status",
        "description": "Read the device-local signed rollout state and whether a trusted release key is configured.",
        "inputSchema": _obj(_device_ref_schema()),
    },
    {
        "name": "agent.update.stage",
        "title": "Stage signed Agent update",
        "description": "FULL_CONTROL: fetch and stage an HTTPS Agent release manifest. The release signing key is device-local/root-owned and cannot be supplied by the MCP caller.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "manifest_url": {"type": "string", "format": "uri"},
            },
            ["manifest_url"],
        ),
    },
    {
        "name": "agent.update.activate",
        "title": "Activate staged Agent update",
        "description": "FULL_CONTROL: re-verify and activate a staged Agent release through the privileged helper. A fresh authenticated health marker is required or the local updater rolls back automatically.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "stage_metadata_path": {"type": "string"},
                "health_timeout_seconds": {
                    "type": "number",
                    "minimum": 5,
                    "maximum": 300,
                },
            },
            ["stage_metadata_path"],
        ),
    },
    {
        "name": "agent.update.rollback",
        "title": "Rollback Agent update",
        "description": "FULL_CONTROL: roll back to the previous committed Agent release and require fresh health before reporting success.",
        "inputSchema": _obj(
            {
                **_device_ref_schema(),
                "health_timeout_seconds": {
                    "type": "number",
                    "minimum": 5,
                    "maximum": 300,
                },
            }
        ),
    },
]


# Read-only owner-scoped CommandCore tool activity.
ACTIVITY_TOOL_NAMES = {
    "activity.feed",
    "activity.watch",
    "commandcore.watch",
    "execution.timeline",
    "execution.timeline.watch",
}
TOOL_DEFINITIONS.extend(
    [
        {
            "name": "activity.feed",
            "title": "Read live CommandCore activity",
            "description": "Owner-scoped activity. Optional STANDARD OAuth-only ephemeral safe operation details: redacted paths, cwd, selected safe command names. Never returns raw commands, file contents or output.",
            "inputSchema": _obj(
                {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    "include_details": {"type": "boolean"},
                    "view": {"type": "string", "enum": ["all", "conversation"]},
                    "session_ref": {"type": "string", "maxLength": 128},
                    "device_id": {"type": "string", "maxLength": 128},
                }
            ),
        },
        {
            "name": "activity.watch",
            "title": "Show CommandCore activity in chat",
            "description": "Open a live, expandable operation timeline INSIDE this ChatGPT conversation (MCP Apps). Call once before a multi-step device task when the user wants to watch what the AI does. Each step can show authorized redacted command, working directory, target file, status and duration. This is not a separate web dashboard.",
            "inputSchema": _obj({}),
        },
        {
            "name": "commandcore.watch",
            "title": "Show CommandCore Live Views",
            "description": "Read-only MCP Apps dashboard with Live Activity for enrolled devices.",
            "inputSchema": _obj({}),
        },
        {
            "name": "execution.timeline.watch",
            "title": "Watch live execution timeline",
            "description": "Open one conversation-scoped live operation timeline with verified device activity, bounded authorized terminal output and file summaries.",
            "inputSchema": _obj({}),
        },
        {
            "name": "execution.timeline",
            "title": "Read live execution timeline",
            "description": "Read bounded, conversation-specific ordered execution events. Only authenticated STANDARD OAuth and current device grants may see details. No filesystem payloads, arbitrary shell arguments or unapproved command output are exposed.",
            "inputSchema": _obj(
                {
                    "session_ref": {"type": "string", "maxLength": 128},
                    "after_seq": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                }
            ),
        },
    ]
)

# MCP annotations are UX/risk hints for clients, never security boundaries.
_READ_ONLY_HINTS = {
    "auth.whoami",
    "devices.list",
    "devices.info",
    "fs.list",
    "fs.stat",
    "fs.read",
    "fs.search",
    "activity.feed",
    "activity.watch",
    "commandcore.watch",
    "execution.timeline",
    "execution.timeline.watch",
    "process.list",
    "process.status",
    "process.output",
    "system.info",
    "system.metrics",
    "transfer.download",
    "git.status",
    "git.diff",
    "git.log",
    "agent.update.status",
    "agents.observe",
    "agents.sessions",
    "agents.approval.inbox",
    "desktop.windows",
    "screen.capture",
    "clipboard.read",
}
# Read-only risk metadata must not lower the OAuth scope of legacy STANDARD tools.
_ANNOTATION_ONLY_READ_TOOLS = {
    "docker.ps",
    "docker.inspect",
    "docker.logs",
}
_DESTRUCTIVE_HINTS = {
    "fs.move",
    "fs.delete",
    "fs.write",
    "fs.patch",
    "fs.copy",
    "shell.exec",
    "process.start",
    "process.stop",
    "transfer.upload",
    "agents.prepare",
    "agents.deliver",
    "desktop.pause",
    "desktop.focus",
    "mouse.move",
    "mouse.scroll",
    "mouse.drag",
    "mouse.click",
    "keyboard.type",
    "keyboard.keypress",
    "clipboard.write",
    "services.manage",
    "package.install",
    "system.reboot",
    "system.shutdown",
    "git.run",
    "docker.exec",
    "docker.run",
    "agent.update.stage",
    "agent.update.activate",
    "agent.update.rollback",
}
_OPEN_WORLD_HINTS = {
    "shell.exec",
    "process.start",
    "package.install",
    "git.run",
    "docker.exec",
    "docker.run",
    "agent.update.stage",
}
for _tool in TOOL_DEFINITIONS:
    _name = _tool["name"]
    _read_only = (
        _name in _READ_ONLY_HINTS or _name in _ANNOTATION_ONLY_READ_TOOLS or _name in {}
    )
    _tool["annotations"] = {
        "title": _tool.get("title", _name),
        "readOnlyHint": _read_only,
        "destructiveHint": False if _read_only else _name in _DESTRUCTIVE_HINTS,
        "idempotentHint": _read_only,
        "openWorldHint": _name in _OPEN_WORLD_HINTS,
    }
    _scope = required_oauth_scope(_name, _READ_ONLY_HINTS)
    _tool["securitySchemes"] = [{"type": "oauth2", "scopes": [_scope]}]
    # Documented ChatGPT compatibility metadata; generic MCP clients can ignore
    # it. These labels do not prescribe the host's tool orchestration or UI.
    _tool["_meta"] = {
        "securitySchemes": _tool["securitySchemes"],
        "openai/toolInvocation/invoking": f"{_tool['title']}…"[:64],
        "openai/toolInvocation/invoked": f"{_tool['title']}: complete"[:64],
    }

TOOL_NAMES = {x["name"] for x in TOOL_DEFINITIONS}
CORE_TOOL_NAMES = {
    "auth.whoami",
    "docker.ps",
    "devices.list",
    "devices.info",
    "devices.select",
    "devices.discover_wake",
    "devices.wake",
    "devices.suspend",
    "devices.power_policy",
    "system.info",
    "system.metrics",
    "fs.list",
    "fs.stat",
    "fs.read",
    "fs.write",
    "fs.patch",
    "fs.search",
    "fs.copy",
    "fs.move",
    "fs.delete",
    "shell.exec",
    "process.list",
    "process.start",
    "process.status",
    "process.output",
    "process.stop",
    "git.status",
    "git.diff",
    "git.log",
    "git.run",
    "transfer.upload",
    "transfer.download",
    "activity.feed",
    "activity.watch",
    "commandcore.watch",
    "execution.timeline",
    "execution.timeline.watch",
    "agents.sessions",
    "agents.observe",
    "agents.prepare",
    "agents.deliver",
    "agents.approval.inbox",
    "desktop.pause",
    "desktop.windows",
    "desktop.focus",
    "screen.capture",
    "mouse.move",
    "mouse.click",
    "mouse.scroll",
    "mouse.drag",
    "keyboard.type",
    "keyboard.keypress",
    "clipboard.read",
    "clipboard.write",
}
CORE_TOOL_DEFINITIONS = [
    {
        **tool,
        "description": "CommandCore canonical endpoint /mcp/core. "
        + tool["description"],
    }
    for tool in TOOL_DEFINITIONS
    if tool["name"] in CORE_TOOL_NAMES
]
DEVICE_TOOLS = (
    TOOL_NAMES
    - {"devices.list", "devices.info", "devices.select"}
    - ACTIVITY_TOOL_NAMES
    - {"agents.approval.inbox"}
)
OAUTH_SHELL_DEFAULT_TIMEOUT_MS = 8_000
OAUTH_SHELL_MAX_TIMEOUT_MS = 10_000

DEFAULT_TIMEOUT_MS = {
    "services.manage": 120000,
    "package.install": 3600000,
    "system.reboot": 30000,
    "system.shutdown": 30000,
    "git.run": 120000,
    "docker.ps": 30000,
    "docker.inspect": 30000,
    "docker.logs": 30000,
    "docker.exec": 120000,
    "docker.run": 3600000,
    "agent.update.status": 30000,
    "agent.update.stage": 360000,
    "agent.update.activate": 120000,
    "agent.update.rollback": 120000,
    "agents.deliver": 150000,
}


class ToolError(Exception):
    def __init__(self, code: str, message: str | None = None):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class ToolService:
    def __init__(
        self,
        db: Database,
        agents: AgentManager,
        selection_ttl_seconds: int,
        public_base_url: str = "",
    ):
        self.db = db
        self.agents = agents
        self.selection_ttl_seconds = selection_ttl_seconds
        self.public_base_url = public_base_url.rstrip("/")
        self.live_activity = LiveActivity()
        self.timeline = LiveExecutionTimeline(self.live_activity.session_tag)
        self._collaboration_ledger: ApprovalLedger | None = None

    def _owner_wake_metadata(
        self, principal: Principal, device: dict[str, Any]
    ) -> dict[str, Any]:
        # Delegated users may use a device but do not receive its wake details.
        if not device.get("is_owner") and not self.db.is_device_manager(
            principal.subject, device["id"]
        ):
            return device
        return {
            **device,
            "wake_config": self.db.get_wake_config(device["owner_id"], device["id"]),
            "wake_discovery": self.db.wake_discovery(device["owner_id"], device["id"]),
            "power_policy": self.db.power_policy(device["owner_id"], device["id"]),
        }

    def _managed_power_target(
        self, principal: Principal, device_id: str
    ) -> dict[str, Any]:
        device = self.db.get_accessible_device(principal.subject, device_id)
        if (
            device is None
            and principal.auth_kind in {"oauth2-panel", "panel-cookie"}
            and self.db.is_device_manager(principal.subject, device_id)
        ):
            # A panel manager may configure a managed target without a command
            # grant; executing a command on a relay still requires a grant.
            raw = self.db.get_device(device_id)
            if raw is not None:
                device = {
                    **raw,
                    "is_owner": False,
                    "access_max_permission_profile": "READ_ONLY",
                }
        if not device or device.get("revoked_at"):
            raise ToolError("device_not_found")
        if not (
            device.get("is_owner")
            or (
                principal.auth_kind in {"oauth2-panel", "panel-cookie", "oauth2"}
                and self.db.is_device_manager(principal.subject, device_id)
            )
        ):
            raise ToolError("device_manager_required")
        return device

    def _power_effective_profile(
        self, principal: Principal, device: dict[str, Any]
    ) -> str:
        # Better Auth panel sessions are authenticated first-party manager
        # sessions, not an OAuth MCP bearer with reduced scopes.
        if principal.auth_kind in {"oauth2-panel", "panel-cookie"}:
            return self._min_profile(
                str(device["permission_profile"]),
                str(device.get("access_max_permission_profile", "READ_ONLY")),
                str(
                    device.get("capabilities", {}).get(
                        "local_max_permission_profile", "STANDARD"
                    )
                ),
            )
        return self._effective_device_profile(principal, device)

    async def _network_probe(
        self, principal: Principal, device: dict[str, Any]
    ) -> list[dict[str, Any]]:
        profile = self._power_effective_profile(principal, device)
        if not allowed(profile, "shell.exec"):
            raise ToolError("wake_discovery_permission_required")
        try:
            cmd = network_probe_command(str(device["platform"]))
            result = await self.agents.dispatch(
                owner_id=principal.subject,
                device={**device, "permission_profile": profile},
                tool="shell.exec",
                arguments={"command": cmd, "timeout_ms": 8000},
                timeout_ms=8000,
            )
            if result.status != "ok" or result.exit_code != 0:
                raise ToolError("wake_discovery_probe_failed")
            return parse_interfaces(result.stdout)
        except (RuntimeError, ValueError, KeyError) as exc:
            raise ToolError("wake_discovery_probe_failed") from exc

    async def discover_wake(
        self,
        principal: Principal,
        device_id: str,
        *,
        automatic: bool = False,
        relay_device_id: str | None = None,
    ) -> dict[str, Any]:
        """Account-scoped, bounded probing; never guess a relay across tenants.

        LAN subnet agreement alone is not verified physical Wake-on-LAN.
        No power state changes or hardware broadcasts happen during discovery.
        """
        target = self._managed_power_target(principal, device_id)
        if self.db.get_wake_config(target["owner_id"], device_id):
            return {
                "status": "already_configured",
                "wake_config": self.db.get_wake_config(target["owner_id"], device_id),
                "wake_verified": bool(
                    self.db.power_policy(target["owner_id"], device_id)[
                        "wake_verified_at"
                    ]
                ),
            }
        online = set(await self.agents.online_device_ids())
        if device_id not in online:
            if not automatic:
                self.db.mark_wake_discovery(
                    device_id, "not_available", source="user-requested"
                )
            return {"status": "device_offline", "candidates": []}
        if automatic and not self.db.claim_wake_discovery(device_id):
            return {"status": "recently_checked", "candidates": []}
        source = "automatic" if automatic else "user-requested"
        try:
            target_interfaces = await self._network_probe(principal, target)
        except ToolError:
            self.db.mark_wake_discovery(device_id, "probe_failed", source=source)
            return {"status": "probe_failed", "candidates": []}
        if not target_interfaces:
            self.db.mark_wake_discovery(device_id, "no_interface", source=source)
            return {"status": "no_compatible_interface", "candidates": []}
        if not any(path.get("medium") == "ethernet" for path in target_interfaces):
            self.db.mark_wake_discovery(device_id, "unsupported_target", source=source)
            return {"status": "unsupported_target", "candidates": []}
        # Must have a common authorized *manager* (not merely a shared
        # bootstrap registry owner or overlapping RFC1918 address).
        devices = self.db.list_accessible_devices(principal.subject)
        relays = []
        for d in devices:
            if d["id"] == device_id or d["id"] not in online or d.get("revoked_at"):
                continue
            if relay_device_id and d["id"] != relay_device_id:
                continue
            if d["owner_id"] != target["owner_id"]:
                continue
            if not (
                d.get("is_owner")
                or (
                    principal.auth_kind in {"oauth2-panel", "panel-cookie", "oauth2"}
                    and self.db.is_device_manager(principal.subject, d["id"])
                )
            ):
                continue
            if not any(
                x in str(d.get("platform", "")).lower() for x in ("linux", "win")
            ):
                continue
            if not allowed(self._power_effective_profile(principal, d), "shell.exec"):
                continue
            relays.append(d)
        if not relays:
            self.db.mark_wake_discovery(device_id, "no_relay", source=source)
            return {"status": "no_authorized_online_relay", "candidates": []}
        candidates = []
        for relay in relays[:8]:
            try:
                relay_interfaces = await self._network_probe(principal, relay)
            except ToolError:
                continue
            for route in matching_paths(target_interfaces, relay_interfaces):
                candidates.append(
                    {
                        "relay_device_id": relay["id"],
                        "relay_name": str(relay["display_name"]),
                        "mac_address": route["mac_address"],
                        "broadcast_address": route["broadcast_address"],
                        "network": route["network"],
                    }
                )
        # Auto-configure only one unambiguous network path; never overwrite a
        # manual or newly concurrent configuration.
        unique = {
            (c["relay_device_id"], c["mac_address"], c["broadcast_address"]): c
            for c in candidates
        }
        candidates = list(unique.values())
        if not candidates:
            status = "network_mismatch"
        elif len(candidates) > 1:
            status = "ambiguous_relay"
        else:
            chosen = candidates[0]
            if self.db.get_wake_config(target["owner_id"], device_id):
                status = "already_configured"
            else:
                try:
                    saved = self.db.upsert_wake_config(
                        target["owner_id"],
                        device_id,
                        relay_device_id=chosen["relay_device_id"],
                        mac_address=chosen["mac_address"],
                        broadcast_address=chosen["broadcast_address"],
                        only_if_unconfigured=True,
                    )
                except ValueError:
                    status = "manual_required"
                else:
                    self.db.mark_wake_discovery(device_id, "configured", source=source)
                    self.db.add_audit(
                        user_id=principal.subject,
                        client_id="commandcore-wake-discovery",
                        device_id=device_id,
                        tool="devices.discover_wake",
                        args_summary=json.dumps(
                            {
                                "relay_device_id": saved["relay_device_id"],
                                "path_status": "unverified",
                                "automatic": automatic,
                            },
                            separators=(",", ":"),
                        ),
                        execution_id=None,
                        status="configured",
                        duration_ms=0,
                        exit_code=0,
                        risk_class="medium",
                    )
                    return {
                        "status": "configured_unverified",
                        "wake_config": saved,
                        "wake_verified": False,
                        "candidates": candidates,
                        "message": "Wake path detected, but hardware suspend/wake has not been verified.",
                    }
        self.db.mark_wake_discovery(device_id, status, source=source)
        return {"status": status, "candidates": candidates}

    async def auto_discover_wake_tick(self) -> None:
        """Bounded public discovery batch; never causes power changes."""
        rows = self.db.discovery_candidates(limit=8)
        semaphore = asyncio.Semaphore(3)

        async def inspect(row: dict[str, Any]) -> None:
            async with semaphore:
                principal = Principal(subject=row["subject"], auth_kind="panel-cookie")
                try:
                    await self.discover_wake(
                        principal, str(row["target_id"]), automatic=True
                    )
                except (ToolError, RuntimeError, ValueError, KeyError):
                    self.db.mark_wake_discovery(str(row["target_id"]), "probe_failed")

        if rows:
            await asyncio.gather(*(inspect(row) for row in rows))

    async def send_wake(self, principal: Principal, device_id: str) -> dict[str, Any]:
        device = self._managed_power_target(principal, device_id)
        online_ids = set(await self.agents.online_device_ids())
        if device["status"] == "online" or (
            device_id in online_ids and device["status"] != "suspended"
        ):
            if (
                self.db.power_policy(device["owner_id"], device_id)["transition_state"]
                == "suspending"
            ):
                raise ToolError(
                    "device_suspending",
                    "Sleep is scheduled; wait for the Agent to disconnect before sending Wake.",
                )
            raise ToolError("device_already_online")
        config = self.db.get_wake_config(device["owner_id"], device_id)
        if not config:
            raise ToolError("wake_not_configured")
        relay_id = str(config["relay_device_id"])
        relay = self._managed_power_target(principal, relay_id)
        if relay["owner_id"] != device["owner_id"]:
            raise ToolError("wake_relay_owner_mismatch")
        if relay_id not in set(await self.agents.online_device_ids()):
            raise ToolError("wake_relay_offline")
        if self.db.get_accessible_device(principal.subject, relay_id) is None:
            raise ToolError("wake_relay_grant_required")
        profile = self._power_effective_profile(principal, relay)
        if not allowed(profile, "shell.exec"):
            raise ToolError("wake_relay_permission_denied")
        try:
            command = wake_command(
                platform=str(relay["platform"]),
                mac_address=str(config["mac_address"]),
                broadcast_address=str(config["broadcast_address"]),
            )
            result = await self.agents.dispatch(
                owner_id=principal.subject,
                device={**relay, "permission_profile": profile},
                tool="shell.exec",
                arguments={"command": command, "timeout_ms": 8000},
                timeout_ms=8000,
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolError("wake_relay_dispatch_failed") from exc
        if (
            result.status != "ok"
            or result.exit_code != 0
            or "WOL_SENT" not in result.stdout
        ):
            raise ToolError("wake_packet_delivery_failed")
        self.db.note_wake_packet(device_id)
        return {
            "state": "wake_packet_sent",
            "device_id": device_id,
            "relay_device_id": relay_id,
            "online_confirmed": False,
        }

    async def request_suspend(
        self,
        principal: Principal,
        device_id: str,
        *,
        confirm: bool,
        dry_run: bool = False,
        automatic: bool = False,
        recovery_seconds: int | None = None,
    ) -> dict[str, Any]:
        device = self._managed_power_target(principal, device_id)
        if confirm is not True:
            raise ToolError("confirm_required")
        if device["status"] != "online" or device_id not in set(
            await self.agents.online_device_ids()
        ):
            raise ToolError("device_not_online")
        profile = self._power_effective_profile(principal, device)
        if profile != "FULL_CONTROL":
            raise ToolError("suspend_full_control_required")
        config = self.db.get_wake_config(device["owner_id"], device_id)
        if not config:
            raise ToolError("wake_not_configured")
        relay = self._managed_power_target(principal, str(config["relay_device_id"]))
        if relay["owner_id"] != device["owner_id"] or relay["id"] not in set(
            await self.agents.online_device_ids()
        ):
            raise ToolError("wake_relay_not_ready")
        if not allowed(self._power_effective_profile(principal, relay), "shell.exec"):
            raise ToolError("wake_relay_permission_denied")
        if (
            self.db.power_policy(device["owner_id"], device_id)["transition_state"]
            == "suspending"
        ):
            raise ToolError("device_suspending")
        try:
            if automatic and recovery_seconds is not None:
                raise ValueError("recovery_manual_test_only")
            command = suspend_command(str(device["platform"]), recovery_seconds)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        if dry_run:
            return {"state": "dry_run", "device_id": device_id, "eligible": True}
        if self.db.device_has_running_jobs(device_id):
            raise ToolError("device_has_active_jobs")
        if not automatic and self.db.recent_device_jobs(device_id, time.time() - 10):
            raise ToolError("device_has_recent_jobs")
        started = time.time()
        try:
            result = await self.agents.dispatch(
                owner_id=principal.subject,
                device={**device, "permission_profile": profile},
                tool="shell.exec",
                arguments={"command": command, "timeout_ms": 8000},
                timeout_ms=8000,
            )
        except RuntimeError as exc:
            raise ToolError("suspend_dispatch_failed") from exc
        if (
            result.status != "ok"
            or result.exit_code != 0
            or "SUSPEND_SCHEDULED" not in result.stdout
        ):
            if recovery_seconds is not None and result.exit_code == 73:
                raise ToolError("recovery_timer_unavailable")
            raise ToolError("suspend_not_scheduled")
        deadline = started + recovery_seconds if recovery_seconds is not None else None
        self.db.note_sleep_requested(
            device_id, principal.subject, recovery_deadline_at=deadline
        )
        return {
            "state": "suspend_scheduled",
            "device_id": device_id,
            "status_pending": True,
            "recovery_deadline_at": deadline,
            "wake_relay_device_id": relay["id"],
        }

    def configure_power_policy(
        self,
        principal: Principal,
        device_id: str,
        *,
        enabled: bool,
        idle_minutes: int,
        confirm: bool,
    ) -> dict[str, Any]:
        device = self._managed_power_target(principal, device_id)
        if self._power_effective_profile(principal, device) != "FULL_CONTROL":
            raise ToolError("power_policy_full_control_required")
        if (
            type(enabled) is not bool
            or type(idle_minutes) is not int
            or not 15 <= idle_minutes <= 240
        ):
            raise ToolError("invalid_power_policy")
        if enabled:
            if confirm is not True:
                raise ToolError("confirm_required")
            if "linux" not in str(device["platform"]).lower():
                raise ToolError("automatic_suspend_platform_unsupported")
            if not self.db.get_wake_config(device["owner_id"], device_id):
                raise ToolError("wake_not_configured")
            if not self.db.power_policy(device["owner_id"], device_id)[
                "wake_verified_at"
            ]:
                raise ToolError("wake_not_verified")
        return self.db.set_power_policy(
            device["owner_id"],
            device_id,
            principal.subject,
            enabled=enabled,
            idle_minutes=idle_minutes,
        )

    async def auto_sleep_tick(self) -> None:
        """Fail-closed policy evaluator. No policy is enabled on enrollment."""
        online = set(await self.agents.online_device_ids())
        for policy in self.db.enabled_power_policies():
            try:
                device_id = str(policy["device_id"])
                actor = str(policy["actor_subject"])
                if (
                    device_id not in online
                    or "linux" not in str(policy["platform"]).lower()
                ):
                    continue
                principal = Principal(subject=actor, auth_kind="panel-cookie")
                device = self._managed_power_target(principal, device_id)
                if self._power_effective_profile(principal, device) != "FULL_CONTROL":
                    continue
                if not self.db.power_policy(device["owner_id"], device_id)[
                    "wake_verified_at"
                ]:
                    continue
                cfg = self.db.get_wake_config(device["owner_id"], device_id)
                if not cfg or str(cfg["relay_device_id"]) not in online:
                    continue
                relay = self._managed_power_target(
                    principal, str(cfg["relay_device_id"])
                )
                if not allowed(
                    self._power_effective_profile(principal, relay), "shell.exec"
                ):
                    continue
                idle_min = int(policy["idle_minutes"])
                # Enabling the policy must never cause immediate sleep on a
                # machine without recorded CommandCore work. The policy's last
                # transition (opt-in, wake, or suspend attempt) starts the clock.
                if time.time() - float(policy["updated_at"]) < idle_min * 60:
                    continue
                if self.db.recent_device_jobs(device_id, time.time() - idle_min * 60):
                    continue
                if not self.db.claim_auto_suspend(device_id, idle_min):
                    continue
                result = await self.agents.dispatch(
                    owner_id=actor,
                    device={**device, "permission_profile": "FULL_CONTROL"},
                    tool="shell.exec",
                    arguments={
                        "command": idle_probe_command(str(device["platform"])),
                        "timeout_ms": 8000,
                    },
                    timeout_ms=8000,
                )
                if (
                    result.status != "ok"
                    or result.exit_code != 0
                    or "CC_IDLE_SAFE" not in result.stdout
                ):
                    continue
                # Probe itself is a recent Agent job; schedule after an
                # explicit new check for pending/other work, not blind sleep.
                if self.db.device_has_running_jobs(device_id):
                    continue
                await self.request_suspend(
                    principal, device_id, confirm=True, automatic=True
                )
                self.db.add_audit(
                    user_id=actor,
                    client_id="commandcore-auto-sleep",
                    device_id=device_id,
                    tool="devices.suspend",
                    args_summary=json.dumps(
                        {"automatic": True, "idle_minutes": idle_min},
                        separators=(",", ":"),
                    ),
                    execution_id=None,
                    status="scheduled",
                    duration_ms=0,
                    exit_code=0,
                    risk_class="critical",
                )
            except (RuntimeError, ToolError, ValueError, KeyError):
                # Lost permissions, absent helpers, busy hosts and disconnects
                # are all reasons to leave a device awake.
                continue

    def _approval_ledger(self) -> ApprovalLedger:
        if self._collaboration_ledger is None:
            # Separate adjacent WAL database avoids modifying the live
            # CommandCore migration sequence during this staged rollout.
            with self.db.lock:
                filename = self.db.conn.execute("PRAGMA database_list").fetchone()[2]
            path = filename + ".collaboration-approvals" if filename else ":memory:"
            self._collaboration_ledger = ApprovalLedger(path)
        return self._collaboration_ledger

    def _register_prepare_receipt(
        self,
        owner_subject: str,
        device_id: str,
        args: dict[str, Any],
        receipt: dict[str, Any],
    ) -> dict[str, Any]:
        sha = str(receipt.get("draft_sha256", ""))
        if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
            # Legacy agent: no claim of native-UI readiness.
            return receipt
        title = str(receipt["title"])
        request_id = str(uuid.uuid4())
        digest = action_digest(
            device_id=device_id,
            window_id=str(receipt["window_id"]),
            title=title,
            process_id=int(receipt["process_id"]),
            process_start=int(receipt["process_start"]),
            draft_id=str(receipt["draft_id"]),
            draft_sha256=sha,
            input_x=int(args["input_x"]),
            input_y=int(args["input_y"]),
            send_key=str(args.get("send_key", "Return")),
        )
        import time as _time

        now = int(_time.time())
        request = Approval(
            request_id=request_id,
            owner_subject=owner_subject,
            device_id=device_id,
            window_id=str(receipt["window_id"]),
            expected_title=title,
            process_id=int(receipt["process_id"]),
            process_start=int(receipt["process_start"]),
            draft_id=str(receipt["draft_id"]),
            draft_sha256=sha,
            action_digest=digest,
            created_at=now,
            expires_at=now + 600,
        )
        self._approval_ledger().create(request)
        return {
            **receipt,
            "approval_request": {
                "request_id": request_id,
                "state": "pending",
                "expires_at": request.expires_at,
                "review": "owner_scoped_preview_only",
                "delivery_authorized": False,
            },
        }

    @staticmethod
    def _profile_rank(profile: str) -> int:
        return {"READ_ONLY": 0, "STANDARD": 1, "FULL_CONTROL": 2}.get(profile, 0)

    @classmethod
    def _min_profile(cls, *profiles: str) -> str:
        rank = min(cls._profile_rank(p) for p in profiles)
        return ("READ_ONLY", "STANDARD", "FULL_CONTROL")[rank]

    @staticmethod
    def _required_scope(name: str) -> str:
        return required_oauth_scope(name, _READ_ONLY_HINTS)

    def _require_scope(self, principal: Principal, name: str) -> None:
        # Bootstrap/panel auth are deployment-admin paths and predate OAuth scopes.
        if principal.auth_kind in {"bootstrap-bearer", "panel-cookie"}:
            return
        required = self._required_scope(name)
        if not scope_allows(principal.scopes, required):
            raise ToolError(
                "insufficient_scope", f"{name} requires OAuth scope {required}"
            )

    @staticmethod
    def _oauth_permission_ceiling(principal: Principal) -> str:
        if principal.auth_kind in {"bootstrap-bearer", "panel-cookie"} or scope_allows(
            principal.scopes, FULL_SCOPE
        ):
            return "FULL_CONTROL"
        if scope_allows(principal.scopes, STANDARD_SCOPE):
            return "STANDARD"
        return "READ_ONLY"

    @classmethod
    def _effective_device_profile(
        cls, principal: Principal, device: dict[str, Any]
    ) -> str:
        access_max = str(
            device.get(
                "access_max_permission_profile",
                "FULL_CONTROL" if device.get("is_owner") else "READ_ONLY",
            )
        )
        return cls._min_profile(
            str(device["permission_profile"]),
            access_max,
            str(
                device.get("capabilities", {}).get(
                    "local_max_permission_profile", "STANDARD"
                )
            ),
            cls._oauth_permission_ceiling(principal),
        )

    def _resolve_device(
        self, principal: Principal, args: dict[str, Any]
    ) -> dict[str, Any]:
        if args.get("device_id"):
            device_id = str(args["device_id"])
        elif args.get("selection_id"):
            try:
                device_id = self.db.resolve_selection(
                    principal.subject, str(args["selection_id"])
                )
            except KeyError as exc:
                raise ToolError("selection_not_found_or_expired") from exc
        else:
            devices = [
                d
                for d in self.db.list_accessible_devices(principal.subject)
                if not d["revoked_at"]
            ]
            if len(devices) == 1:
                return devices[0]
            raise ToolError(
                "device_required",
                "Pass device_id or selection_id when more than one device is registered.",
            )
        device = self.db.get_accessible_device(principal.subject, device_id)
        if not device:
            raise ToolError("device_not_found")
        if device["revoked_at"]:
            raise ToolError("device_revoked")
        return device

    async def relay_owner_job(
        self, principal: Principal, envelope: dict[str, Any]
    ) -> dict[str, Any]:
        """Internal relay only; no public/MCP entry point or signing authority."""
        if (
            principal.auth_kind != "oauth2"
            or not principal.issuer
            or not principal.subject
            or principal.client_id in {"", "unknown", "oauth-client"}
            or not scope_allows(principal.scopes, FULL_SCOPE)
        ):
            raise ToolError("owner_job_oauth_required")
        try:
            job = parse_routing(envelope, audience=self.public_base_url)
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise ToolError("invalid_owner_job_envelope") from exc
        return await self.call(
            principal,
            job["tool"],
            {**job["arguments"], "device_id": job["device_id"]},
            _owner_job=envelope,
            _approved_execution_id=job["execution_id"],
        )

    async def call(
        self,
        principal: Principal,
        name: str,
        args: dict[str, Any],
        *,
        host_session: str | None = None,
        _owner_job: dict[str, Any] | None = None,
        _approved_execution_id: str | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        device_id: str | None = None
        execution_id: str | None = None
        managed_process_id: str | None = None
        status = "ok"
        exit_code: int | None = None
        source_token = source.set(
            {"auth_kind": principal.auth_kind, "client_id": principal.client_id}
        )
        live_key: str | None = None
        try:
            self._require_scope(principal, name)
            if name == "execution.timeline.watch":
                if not (
                    principal.auth_kind == "oauth2"
                    and principal.issuer
                    and principal.subject
                    and principal.client_id
                    and scope_allows(principal.scopes, STANDARD_SCOPE)
                ):
                    raise ToolError("insufficient_scope")
                return {
                    "state": "timeline_ready",
                    **self.live_activity.issue_viewer(principal, host_session),
                    "mode": "read_only",
                }
            if name == "execution.timeline":
                cursor = args.get("after_seq", 0)
                limit = args.get("limit", 50)
                ref = args.get("session_ref")
                devices = self.db.list_accessible_devices(principal.subject)
                try:
                    if ref is not None:
                        if not isinstance(ref, str):
                            raise ValueError("Invalid viewer reference")
                        verified_tag = self.live_activity.resolve_viewer(principal, ref)
                        return self.timeline.read_verified_viewer(
                            principal,
                            verified_tag,
                            devices,
                            after_seq=cursor,
                            limit=limit,
                        )
                    return self.timeline.read(
                        principal,
                        host_session,
                        devices,
                        after_seq=cursor,
                        limit=limit,
                    )
                except (PermissionError, ValueError) as exc:
                    raise ToolError("invalid_timeline_view", str(exc)) from exc
            if name == "activity.feed":
                limit = args.get("limit", 25)
                if type(limit) is not int or not 1 <= limit <= 50:
                    raise ToolError("invalid_limit")
                detailed = args.get("include_details", False)
                if type(detailed) is not bool:
                    raise ToolError("invalid_include_details")
                if detailed and (
                    principal.auth_kind != "oauth2"
                    or not principal.issuer
                    or not principal.client_id
                    or not scope_allows(principal.scopes, STANDARD_SCOPE)
                ):
                    raise ToolError(
                        "insufficient_scope",
                        "Activity details require authenticated STANDARD OAuth",
                    )
                view = args.get("view", "all")
                if view not in {"all", "conversation"}:
                    raise ToolError("invalid_activity_view")
                requested_device = args.get("device_id")
                if requested_device is not None and (
                    not isinstance(requested_device, str)
                    or not 1 <= len(requested_device) <= 128
                ):
                    raise ToolError("invalid_device_filter")
                session_tag = None
                if view == "conversation":
                    ref = args.get("session_ref")
                    if (
                        ref is None
                        and principal.auth_kind == "oauth2"
                        and principal.issuer
                        and principal.client_id
                    ):
                        # The model-side watch call may omit host metadata, but a
                        # widget-originated activity.feed call may carry it.
                        # Never replace an invalid explicit viewer ref with a
                        # different conversation or unscoped account history.
                        session_tag = self.live_activity.session_tag(host_session)
                    elif isinstance(ref, str):
                        session_tag = self.live_activity.resolve_viewer(principal, ref)
                    if session_tag is None:
                        raise ToolError(
                            "invalid_session_view",
                            "Verified conversation attribution unavailable",
                        )
                return self.live_activity.snapshot(
                    principal,
                    self.db.recent_audit(principal.subject, limit=100),
                    self.db.list_accessible_devices(principal.subject),
                    limit,
                    include_details=detailed,
                    session_tag=session_tag,
                    device_filter=requested_device,
                )
            if name == "activity.watch":
                return {
                    "state": "monitor_ready",
                    **self.live_activity.issue_viewer(principal, host_session),
                    "mode": "read_only",
                    **(
                        {"dashboard_url": self.public_base_url + "/?view=activity"}
                        if self.public_base_url
                        else {}
                    ),
                }
            if name == "commandcore.watch":
                return {
                    "state": "dashboard_ready",
                    **self.live_activity.issue_viewer(principal, host_session),
                    **(
                        {"dashboard_url": self.public_base_url + "/?view=activity"}
                        if self.public_base_url
                        else {}
                    ),
                    "mode": "read_only",
                }
            # Do not flood Activity with read-only activity/timeline polling queries.
            if name not in {
                "activity.feed",
                "activity.watch",
                "commandcore.watch",
                "execution.timeline",
                "execution.timeline.watch",
            }:
                live_key = self.live_activity.begin(
                    principal, name, args, host_session=host_session
                )
                if getattr(self, "timeline", None) is not None:
                    self.timeline.begin(principal, host_session, live_key, name, args)
                source.get()["operation_id"] = live_key
                ui_sink = operation_ui_context.get()
                if isinstance(ui_sink, dict):
                    ui_sink["operation_id"] = live_key
            if name == "auth.whoami":
                devices = self.db.list_accessible_devices(principal.subject)
                grants = []
                for d in devices:
                    if d["revoked_at"]:
                        continue
                    effective = self._effective_device_profile(principal, d)
                    grants.append(
                        {
                            "device_id": d["id"],
                            "display_name": d["display_name"],
                            "grant_ceiling": d["access_max_permission_profile"],
                            "effective_permission": effective,
                        }
                    )
                return {
                    "subject": principal.subject,
                    "issuer": principal.issuer or None,
                    "oauth_scopes": list(principal.scopes),
                    "device_grants": grants,
                }
            if name == "agents.approval.inbox":
                items = self._approval_ledger().list_pending(
                    owner_subject=principal.subject, limit=int(args.get("limit", 20))
                )
                return {
                    "approval_requests": [
                        {
                            "request_id": r.request_id,
                            "device_id": r.device_id,
                            "window_id": r.window_id,
                            "window_title": r.expected_title,
                            "created_at": r.created_at,
                            "expires_at": r.expires_at,
                            "status": r.status,
                            "delivery_authorized": False,
                            "decision_route": "not_enabled",
                        }
                        for r in items
                    ]
                }
            if name == "devices.list":
                return {
                    "devices": [
                        self._owner_wake_metadata(principal, d)
                        for d in self.db.list_accessible_devices(principal.subject)
                        if not d["revoked_at"]
                    ]
                }
            if name == "devices.select":
                try:
                    device = self.db.resolve_accessible_device(
                        principal.subject, str(args.get("device", ""))
                    )
                except (KeyError, ValueError, PermissionError) as exc:
                    raise ToolError(str(exc).strip("'")) from exc
                self.live_activity.set_device(live_key, device["id"])
                if getattr(self, "timeline", None) is not None:
                    self.timeline.device(live_key, device["id"])
                sel = self.db.create_selection(
                    principal.subject, device["id"], self.selection_ttl_seconds
                )
                return {**sel, "device": self._owner_wake_metadata(principal, device)}
            if name == "devices.info":
                if args.get("device_ref"):
                    try:
                        return {
                            "device": self._owner_wake_metadata(
                                principal,
                                self.db.resolve_accessible_device(
                                    principal.subject, str(args["device_ref"])
                                ),
                            )
                        }
                    except (KeyError, ValueError, PermissionError) as exc:
                        raise ToolError(str(exc).strip("'")) from exc
                device = self._resolve_device(principal, args)
                return {"device": self._owner_wake_metadata(principal, device)}

            if name == "devices.discover_wake":
                device = self._resolve_device(principal, args)
                return await self.discover_wake(principal, str(device["id"]))
            if name == "devices.wake":
                device = self._resolve_device(principal, args)
                return await self.send_wake(principal, str(device["id"]))
            if name == "devices.suspend":
                device = self._resolve_device(principal, args)
                return await self.request_suspend(
                    principal,
                    str(device["id"]),
                    confirm=args.get("confirm") is True,
                    dry_run=args.get("dry_run") is True,
                    recovery_seconds=args.get("recovery_seconds"),
                )
            if name == "devices.power_policy":
                device = self._resolve_device(principal, args)
                if "enabled" not in args and "idle_minutes" not in args:
                    return {
                        "power_policy": self.db.power_policy(
                            device["owner_id"], device["id"]
                        )
                    }
                return {
                    "power_policy": self.configure_power_policy(
                        principal,
                        str(device["id"]),
                        enabled=args.get("enabled"),
                        idle_minutes=args.get("idle_minutes", 30),
                        confirm=args.get("confirm") is True,
                    )
                }

            if name not in DEVICE_TOOLS:
                raise ToolError("unknown_tool")
            device = self._resolve_device(principal, args)
            device_id = device["id"]
            self.live_activity.set_device(live_key, device_id)
            if getattr(self, "timeline", None) is not None:
                self.timeline.device(live_key, device_id)
            effective_profile = self._effective_device_profile(principal, device)
            if not allowed(effective_profile, name):
                raise ToolError(
                    "permission_denied",
                    f"{name} is not allowed by effective profile {effective_profile}",
                )
            if (
                device["status"] == "online"
                and self.db.power_policy(device["owner_id"], device_id)[
                    "transition_state"
                ]
                == "suspending"
            ):
                raise ToolError(
                    "device_suspending",
                    "Sleep is scheduled; the original command was not executed. Poll devices.info.",
                )
            if device["status"] != "online":
                if device["status"] in {
                    "suspended",
                    "offline",
                } and self.db.get_wake_config(device["owner_id"], device_id):
                    await self.send_wake(principal, device_id)
                    # Do not execute the original command until reconnection is
                    # confirmed. MCP callers can safely poll and retry without
                    # risking an ambiguous write that outlives their timeout.
                    raise ToolError(
                        "device_waking",
                        "Wake signal sent; original command was not executed. "
                        "Call devices.info until status is online, then retry.",
                    )
                raise ToolError("device_offline")
            if _owner_job is not None and (
                not device.get("is_owner")
                or effective_profile != "FULL_CONTROL"
                or device.get("capabilities", {}).get(
                    "owner_job_authorization_required"
                )
                is not True
            ):
                raise ToolError("owner_job_device_not_eligible")
            device = dict(device)
            device["permission_profile"] = effective_profile
            forwarded = {
                k: v for k, v in args.items() if k not in {"device_id", "selection_id"}
            }
            # Older Agents must not silently ignore a narrowing filter.
            capabilities = device.get("capabilities", {})
            if (
                name == "process.list"
                and any(
                    k in forwarded
                    for k in ("contains_any", "pid", "parent_pid", "uid", "state")
                )
                and not capabilities.get("structured_process_filters")
            ):
                raise ToolError(
                    "unsupported_argument",
                    "This Agent does not support structured process filters; use the literal filter.",
                )
            if (
                name == "fs.search"
                and any(k in forwarded for k in ("exclude_dirs", "max_file_bytes"))
                and not capabilities.get("search_exclusions")
            ):
                raise ToolError(
                    "unsupported_argument",
                    "This Agent does not support search exclusions or size selection.",
                )
            # The ChatGPT MCP host can stop waiting before an Agent completes a
            # long synchronous command. Reject these calls BEFORE dispatch so
            # a host timeout cannot masquerade as a failed (but executed) write.
            # process.start/status/output are the durable long-work interface.
            if name == "shell.exec" and principal.auth_kind == "oauth2":
                requested = forwarded.get("timeout_ms", OAUTH_SHELL_DEFAULT_TIMEOUT_MS)
                if (
                    type(requested) is not int
                    or not 100 <= requested <= OAUTH_SHELL_MAX_TIMEOUT_MS
                ):
                    raise ToolError(
                        "use_managed_process",
                        "Long shell command not started. Use process.start, "
                        "then process.status and process.output; "
                        "shell.exec supports at most 10000 ms in ChatGPT.",
                    )
                forwarded["timeout_ms"] = requested
            timeout_ms = int(
                forwarded.get("timeout_ms", DEFAULT_TIMEOUT_MS.get(name, 30000))
            )
            result = await self.agents.dispatch(
                owner_id=principal.subject,
                device=device,
                tool=name,
                arguments=forwarded,
                timeout_ms=timeout_ms,
                **(
                    {
                        "owner_job": _owner_job,
                        "approved_execution_id": _approved_execution_id,
                    }
                    if _owner_job is not None
                    else {}
                ),
            )
            execution_id = result.execution_id
            status = result.status
            exit_code = result.exit_code
            payload = {
                "execution_id": result.execution_id,
                "status": result.status,
                "exit_code": result.exit_code,
                "result": result.result,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "output_capture": result.output_capture,
                "summary": f"{name} on {device['display_name']}: {result.status}",
            }
            if name == "process.start" and result.status in {
                "ok",
                "started",
                "completed",
            }:
                managed_value = (
                    result.result.get("process_id")
                    if isinstance(result.result, dict)
                    else None
                )
                if isinstance(managed_value, str) and re.fullmatch(
                    r"[0-9a-fA-F-]{36}", managed_value
                ):
                    managed_process_id = managed_value
            if (
                name == "agents.prepare"
                and result.status == "ok"
                and isinstance(result.result, dict)
            ):
                payload["result"] = self._register_prepare_receipt(
                    principal.subject, device_id, forwarded, result.result
                )
            if result.error:
                payload["error"] = result.error
            if result.status not in {"ok", "completed", "started"}:
                raise ToolError("remote_execution_failed", str(payload))
            return payload
        except ToolError:
            status = "error"
            raise
        except Exception as exc:
            status = "error"
            raise ToolError("internal_error", str(exc)) from exc
        finally:
            source.reset(source_token)
            duration_ms = int((time.perf_counter() - started) * 1000)
            audit_id: int | None = None
            try:
                if name != "activity.feed":
                    audit_id = self.db.add_audit(
                        user_id=principal.subject,
                        client_id=principal.client_id,
                        device_id=device_id,
                        tool=name if name in TOOL_NAMES else "unknown_tool",
                        args_summary=json.dumps(
                            argument_summary(args), separators=(",", ":")
                        ),
                        execution_id=execution_id,
                        status=status,
                        duration_ms=duration_ms,
                        exit_code=exit_code,
                        risk_class=risk_class(name),
                    )
            finally:
                self.live_activity.finish(
                    live_key,
                    status=status,
                    execution_id=execution_id,
                    audit_id=audit_id,
                    exit_code=exit_code,
                    managed_process_id=managed_process_id,
                )
                timeline = getattr(self, "timeline", None)
                if timeline is not None:
                    timeline.finish(
                        live_key,
                        status=status,
                        exit_code=exit_code,
                        duration_ms=duration_ms,
                    )
                    if managed_process_id:
                        timeline.attach_process(live_key, managed_process_id)
