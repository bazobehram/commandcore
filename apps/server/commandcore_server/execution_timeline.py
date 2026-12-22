"""Conversation-scoped, bounded Live Execution Timeline.

Not a general audit/logging database. No long-term raw credentials, argv or
unbounded output. Every read is bound to verified issuer/subject/client/session,
STANDARD OAuth scope and *current* device grants. This module never reads the
OS, infers paths, executes commands, or changes permissions.
"""

from __future__ import annotations

import re
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .activity_visibility import safe_operation_detail
from .auth import STANDARD_SCOPE, scope_allows
from .models import Principal
from .shell_receipt import _cc_safe_shell_display, _cc_terminal_display

_TERMINAL_TOOLS = {"shell.exec", "process.start", "process.output"}
_FILE_TOOLS = {
    "fs.read",
    "fs.list",
    "fs.stat",
    "fs.search",
    "fs.write",
    "fs.patch",
    "fs.copy",
    "fs.move",
    "fs.delete",
    "git.diff",
    "git.run",
}
_SECRET_PATTERN = re.compile(
    r"(?i)(?:bearer\s+\S+|(?:api[_-]?key|token|password|secret)\s*[:=]\s*\S+)"
)
_ALLOWED_STATUSES = {
    "running",
    "ok",
    "completed",
    "error",
    "timeout",
    "canceled",
    "started",
}
_MAX_EVENTS = 512
_MAX_AGE = 900
_MAX_CHUNK = 4096
_MAX_OUTPUT = 8192


def _safe_display(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    metadata = safe_operation_detail(tool, args)
    if tool not in _TERMINAL_TOOLS:
        effect = "attempted_write" if metadata.get("effect") == "write" else "read"
        summary: dict[str, Any] = {
            "path": metadata.get("path")
            or metadata.get("source")
            or metadata.get("destination"),
            "effect": effect,
            "patch_count": metadata.get("patch_count"),
        }
        if tool == "fs.patch":
            summary["diff"] = "Patch requested; file contents hidden."
        elif tool in {"fs.write", "fs.copy", "fs.move", "fs.delete"}:
            summary["diff"] = "File change requested; raw file contents hidden."
        elif tool in {"git.diff", "git.run"}:
            summary["diff"] = "Git diff requires a separate authorized read."
        return summary
    command_name = metadata.get("command_name", "[hidden]")
    if tool in {"shell.exec", "process.start"}:
        preview = _cc_safe_shell_display(args)
        visibility = preview["visibility"]
        if visibility == "visible":
            return {
                "command": preview["command"][:240],
                "command_visibility": visibility,
                "output_policy": "bounded_visible",
            }
        if visibility in {"redacted", "shortened"}:
            return {
                "command": preview["command"][:240],
                "command_visibility": visibility,
                "preview_reason": preview["reason"],
                "output_policy": "hidden",
            }
        return {
            "command": command_name,
            "command_visibility": "withheld",
            "preview_reason": preview["reason"],
            "output_policy": "hidden",
        }
    return {
        "command": command_name,
        "command_visibility": "withheld",
        "output_policy": "hidden",
    }


def _sanitized_chunk(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text, _ = _cc_terminal_display(value, _MAX_CHUNK)
    return _SECRET_PATTERN.sub("[REDACTED]", text)


@dataclass
class _Row:
    operation_id: str
    issuer: str
    subject: str
    client_id: str
    session_tag: str
    tool: str
    started: float
    device_id: str | None = None
    device_name: str | None = None
    status: str = "running"
    summary: dict[str, Any] = field(default_factory=dict)
    exit_code: int | None = None
    duration_ms: int | None = None
    stdout: str = ""
    stderr: str = ""
    output_truncated: bool = False
    finished: float | None = None
    last_seq: int = 0


class LiveExecutionTimeline:
    """One in-memory sequenced event stream, scoped to the same OAuth conversation."""

    def __init__(self, session_tag, *, clock=time.time, resolve_session_tag=None):
        self._session_tag = session_tag
        self._resolve_session_tag = resolve_session_tag
        self._clock = clock
        self._sequence = 0
        self._rows: dict[str, _Row] = {}
        self._events: deque[tuple[float, dict[str, Any]]] = deque()
        self._managed_processes: dict[str, str] = {}
        self._process_offsets: dict[tuple[str, str], int] = {}

    def _identity(
        self, principal: Principal, session: str | None
    ) -> tuple[str, str, str, str] | None:
        if not (
            principal.auth_kind == "oauth2"
            and principal.subject
            and principal.issuer
            and principal.client_id not in ("", "unknown", "oauth-client")
            and scope_allows(principal.scopes, STANDARD_SCOPE)
        ):
            return None
        tag = (
            self._resolve_session_tag(principal, session)
            if self._resolve_session_tag is not None
            else self._session_tag(session)
        )
        if not tag:
            return None
        return principal.issuer, principal.subject, principal.client_id, tag

    def _expire(self) -> None:
        now = self._clock()
        while self._events and now - self._events[0][0] > _MAX_AGE:
            self._events.popleft()
        for key, row in tuple(self._rows.items()):
            if (
                now - (row.finished if row.finished is not None else row.started)
                > _MAX_AGE
            ):
                self._rows.pop(key, None)
        self._managed_processes = {
            process_id: op
            for process_id, op in self._managed_processes.items()
            if op in self._rows
        }
        self._process_offsets = {
            key: pos
            for key, pos in self._process_offsets.items()
            if key[0] in self._managed_processes
        }
        while len(self._rows) > _MAX_EVENTS:
            self._rows.pop(next(iter(self._rows)))
        while len(self._events) > _MAX_EVENTS:
            self._events.popleft()

    def _emit(self, row: _Row, kind: str, **data: Any) -> None:
        self._sequence += 1
        row.last_seq = self._sequence
        event = {
            "seq": self._sequence,
            "operation_id": row.operation_id,
            "tool": row.tool,
            "device_id": row.device_id,
            **({"device": row.device_name} if row.device_name else {}),
            "kind": kind,
            "status": row.status,
            "at": self._clock(),
            **data,
        }
        self._events.append((event["at"], event))
        self._expire()

    def begin(
        self,
        principal: Principal,
        host_session: str | None,
        operation_id: str,
        tool: str,
        args: dict[str, Any] | None = None,
    ) -> bool:
        identity = self._identity(principal, host_session)
        if identity is None or not isinstance(operation_id, str):
            return False
        try:
            if str(uuid.UUID(operation_id)) != operation_id:
                return False
        except (ValueError, TypeError):
            return False
        if operation_id in self._rows:
            return False
        self._expire()
        row = _Row(
            operation_id,
            *identity,
            tool,
            self._clock(),
            summary=_safe_display(tool, args or {}),
        )
        self._rows[operation_id] = row
        self._emit(row, "started", summary=row.summary)
        return True

    def device(
        self,
        operation_id: str | None,
        device_id: str,
        *,
        device_name: str | None = None,
    ) -> None:
        row = self._rows.get(operation_id or "")
        if row and isinstance(device_id, str) and device_id:
            row.device_id = device_id
            if isinstance(device_name, str) and device_name:
                row.device_name = device_name[:80]
            self._emit(row, "device")

    def attach_process(self, operation_id: str | None, process_id: str) -> None:
        row = self._rows.get(operation_id or "")
        if (
            row
            and row.tool == "process.start"
            and row.status in {"ok", "started", "completed"}
            and isinstance(process_id, str)
            and len(process_id) == 36
        ):
            self._managed_processes[process_id] = row.operation_id
            row.summary["managed_process_id"] = process_id
            row.summary["process_stopped"] = False
            self._emit(row, "process", summary=dict(row.summary))

    def mark_process_stopped(
        self,
        principal: Principal,
        host_session: str | None,
        process_id: str | None,
    ) -> None:
        if not isinstance(process_id, str):
            return
        op = self._managed_processes.get(process_id)
        row = self._rows.get(op or "")
        if not row or self._identity(principal, host_session) != (
            row.issuer,
            row.subject,
            row.client_id,
            row.session_tag,
        ):
            return
        row.summary["process_stopped"] = True
        self._emit(row, "process", summary=dict(row.summary))

    def output(
        self,
        operation_id: str | None,
        stream: str,
        chunk: Any,
        *,
        source_process: str | None = None,
    ) -> None:
        row = self._rows.get(operation_id or "")
        if not row or stream not in {"stdout", "stderr"}:
            return
        if (
            source_process
            and self._managed_processes.get(source_process) != row.operation_id
        ):
            return
        if row.summary.get("output_policy") != "bounded_visible":
            return
        if row.finished is not None and not source_process:
            return
        sanitized = _sanitized_chunk(chunk)
        if not sanitized:
            return
        prior = getattr(row, stream)
        room = max(0, _MAX_OUTPUT - len(prior))
        if room == 0:
            row.output_truncated = True
            return
        retained = sanitized[:room]
        setattr(row, stream, prior + retained)
        if len(sanitized) > room or len(chunk) > _MAX_CHUNK:
            row.output_truncated = True
        self._emit(
            row, "output", stream=stream, chunk=retained, truncated=row.output_truncated
        )

    def process_output(
        self,
        principal: Principal,
        host_session: str | None,
        process_id: str,
        stream: str,
        chunk: Any,
        *,
        offset: int = 0,
    ) -> None:
        op = self._managed_processes.get(process_id)
        row = self._rows.get(op or "")
        if not row or self._identity(principal, host_session) != (
            row.issuer,
            row.subject,
            row.client_id,
            row.session_tag,
        ):
            return
        if type(offset) is not int or offset < 0 or not isinstance(chunk, str):
            return
        key = (process_id, stream)
        old = self._process_offsets.get(key, 0)
        if offset < old:
            # A repeat poll must not replay overlapping output.
            chunk = chunk[old - offset :]
            offset = old
        if not chunk:
            return
        self._process_offsets[key] = offset + len(chunk)
        self.output(op, stream, chunk, source_process=process_id)

    def finish(
        self,
        operation_id: str | None,
        *,
        status: str,
        exit_code: int | None,
        duration_ms: int | None,
        stats: dict[str, Any] | None = None,
    ) -> None:
        row = self._rows.get(operation_id or "")
        if row is None or row.finished is not None:
            return
        row.status = status if status in _ALLOWED_STATUSES else "error"
        if type(exit_code) is int and exit_code != 0:
            row.status = "error"
        row.exit_code = exit_code if type(exit_code) is int else None
        row.duration_ms = max(0, duration_ms) if type(duration_ms) is int else None
        row.finished = self._clock()
        if row.tool in {"fs.write", "fs.patch", "fs.copy", "fs.move", "fs.delete"}:
            verified = row.status in {"ok", "completed"}
            if verified:
                row.summary["effect"] = "verified_write"
                if row.tool == "fs.patch":
                    replacements = (
                        stats.get("replacements")
                        if isinstance(stats, dict)
                        and isinstance(stats.get("replacements"), int)
                        else row.summary.get("patch_count") or 0
                    )
                    row.summary["replacements"] = replacements
                    row.summary["diff"] = (
                        f"{replacements} replacement(s) applied; file contents hidden."
                    )
                elif row.tool == "fs.write":
                    bytes_written = (
                        stats.get("bytes_written")
                        if isinstance(stats, dict)
                        and isinstance(stats.get("bytes_written"), int)
                        else None
                    )
                    if bytes_written is not None:
                        row.summary["bytes_written"] = bytes_written
                        row.summary["diff"] = (
                            f"File written ({bytes_written} bytes); "
                            "file contents hidden."
                        )
                    else:
                        row.summary["diff"] = "File written; file contents hidden."
                elif row.tool == "fs.delete":
                    row.summary["diff"] = "Target deleted."
                elif row.tool == "fs.move":
                    row.summary["diff"] = "Target moved."
                elif row.tool == "fs.copy":
                    row.summary["diff"] = "Target copied."
            else:
                row.summary["effect"] = "failed_or_unverified"
        self._emit(
            row,
            "finished",
            exit_code=row.exit_code,
            duration_ms=row.duration_ms,
            summary=dict(row.summary),
            truncated=row.output_truncated,
        )

    def operation_snapshots(
        self,
        principal: Principal,
        session_tag: str | None,
        devices: list[dict[str, Any]],
        operation_ids: set[str],
    ) -> dict[str, dict[str, Any]]:
        """Return bounded, redacted per-operation snapshots for verified callers."""
        if not (
            operation_ids
            and session_tag
            and isinstance(session_tag, str)
            and len(session_tag) == 64
            and principal.auth_kind == "oauth2"
            and principal.issuer
            and principal.subject
            and principal.client_id not in ("", "unknown", "oauth-client")
            and scope_allows(principal.scopes, STANDARD_SCOPE)
        ):
            return {}
        self._expire()
        identity = (
            principal.issuer,
            principal.subject,
            principal.client_id,
            session_tag,
        )
        ids = {
            item["id"]
            for item in devices
            if not item.get("revoked_at") and "id" in item
        }
        snapshots: dict[str, dict[str, Any]] = {}
        for op_id in operation_ids:
            row = self._rows.get(op_id)
            if (
                row is None
                or (row.issuer, row.subject, row.client_id, row.session_tag) != identity
            ):
                continue
            if row.device_id and row.device_id not in ids:
                continue
            entry: dict[str, Any] = {
                "summary": dict(row.summary),
                "exit_code": row.exit_code,
                "truncated": row.output_truncated,
            }
            if row.device_id:
                entry["device_id"] = row.device_id
            if row.summary.get("output_policy") == "bounded_visible":
                if row.stdout:
                    entry["stdout"] = row.stdout[-4096:]
                if row.stderr:
                    entry["stderr"] = row.stderr[-2048:]
            snapshots[op_id] = entry
        return snapshots

    def read(
        self,
        principal: Principal,
        host_session: str | None,
        devices: list[dict[str, Any]],
        *,
        after_seq: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        return self._read_authorized(
            principal,
            self._identity(principal, host_session),
            devices,
            after_seq=after_seq,
            limit=limit,
        )

    def read_verified_viewer(
        self,
        principal: Principal,
        session_tag: str | None,
        devices: list[dict[str, Any]],
        *,
        after_seq: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        # Only the server should call this with a tag previously verified
        # by LiveActivity.resolve_viewer(principal, session_ref).
        if not (
            session_tag
            and isinstance(session_tag, str)
            and len(session_tag) == 64
            and principal.auth_kind == "oauth2"
            and principal.issuer
            and principal.subject
            and principal.client_id not in ("", "unknown", "oauth-client")
            and scope_allows(principal.scopes, STANDARD_SCOPE)
        ):
            raise PermissionError("Verified STANDARD OAuth viewer required")
        identity = (
            principal.issuer,
            principal.subject,
            principal.client_id,
            session_tag,
        )
        return self._read_authorized(
            principal, identity, devices, after_seq=after_seq, limit=limit
        )

    def _read_authorized(
        self,
        principal: Principal,
        identity,
        devices: list[dict[str, Any]],
        *,
        after_seq: int,
        limit: int,
    ) -> dict[str, Any]:
        if identity is None:
            raise PermissionError("Verified STANDARD OAuth conversation required")
        if (
            type(after_seq) is not int
            or after_seq < 0
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("Invalid timeline cursor or limit")
        self._expire()
        ids = {
            item["id"]
            for item in devices
            if not item.get("revoked_at") and "id" in item
        }
        result = []
        for _, event in self._events:
            if event["seq"] <= after_seq:
                continue
            row = self._rows.get(event["operation_id"])
            if (
                row is None
                or (row.issuer, row.subject, row.client_id, row.session_tag) != identity
            ):
                continue
            if row.device_id:
                if row.device_id not in ids:
                    continue
            elif not row.tool.startswith("browser."):
                continue
            result.append(dict(event))
            if len(result) >= limit:
                break
        return {
            "events": result,
            "latest_sequence": self._sequence,
            "next_after_seq": result[-1]["seq"] if result else after_seq,
            "truncated": bool(result and result[0]["seq"] > after_seq + 1),
            "retention_seconds": _MAX_AGE,
            "output_policy": "Redacted, bounded output is shown for non-sensitive commands; sensitive inputs and outputs remain withheld.",
        }
