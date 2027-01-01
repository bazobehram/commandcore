"""Bounded disposable proposal queue for the independent owner signer.

No signing authority, privileged execution, persistent grant, or production
transport is provided here. The local helper independently verifies signatures.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

PROPOSAL_TTL = 300
MAX_PENDING = 16
MAX_TERMINAL = 64
TERMINAL_TTL = 300
MAX_COMMAND_BYTES = 8192


def _arguments_json(arguments: dict[str, Any]) -> str:
    if not isinstance(arguments, dict) or not {"command", "timeout_ms"} <= set(
        arguments
    ):
        raise ValueError("command and timeout required")
    if set(arguments) - {"command", "timeout_ms", "cwd"}:
        raise ValueError("unsupported temporary operation arguments")
    command, timeout = arguments["command"], arguments["timeout_ms"]
    if (
        not isinstance(command, str)
        or not command.strip()
        or "\0" in command
        or len(command.encode("utf-8", errors="strict")) > MAX_COMMAND_BYTES
        or type(timeout) is not int
        or not 100 <= timeout <= 10000
    ):
        raise ValueError("invalid bounded shell operation")
    if "cwd" in arguments:
        cwd = arguments["cwd"]
        if (
            not isinstance(cwd, str)
            or not cwd.startswith("/")
            or "\0" in cwd
            or len(cwd.encode("utf-8", errors="strict")) > 4096
        ):
            raise ValueError("invalid working directory")
    return json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


@dataclass(frozen=True)
class Proposal:
    execution_id: str
    owner: str
    requester_client: str
    approver_client: str
    device_id: str
    audience: str
    expires_at: int
    arguments_json: str

    def preview(self) -> dict[str, Any]:
        # Generate a fresh object. Callers cannot mutate the queued operation.
        return {
            "execution_id": self.execution_id,
            "device_id": self.device_id,
            "audience": self.audience,
            "tool": "shell.exec",
            "arguments": json.loads(self.arguments_json),
            "proposal_expires_at": self.expires_at,
        }


def new_proposal(
    *,
    owner: str,
    requester_client: str,
    approver_client: str,
    device_id: str,
    audience: str,
    arguments: dict[str, Any],
    now: int,
) -> Proposal:
    for value in (owner, requester_client, approver_client):
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 1024:
            raise ValueError("invalid proposal identity")
    if requester_client == approver_client:
        raise ValueError("different requester and independent approver required")
    device = uuid.UUID(device_id)
    if (
        str(device) != device_id
        or device.version != 4
        or not isinstance(audience, str)
        or not audience.startswith("https://")
        or len(audience.encode("utf-8")) > 2048
    ):
        raise ValueError("invalid recipient")
    return Proposal(
        str(uuid.uuid4()),
        owner,
        requester_client,
        approver_client,
        device_id,
        audience,
        now + PROPOSAL_TTL,
        _arguments_json(arguments),
    )


def matches_operation(
    proposal: Proposal, owner: str, approver_client: str, job: dict[str, Any], now: int
) -> bool:
    return (
        (proposal.owner, proposal.approver_client) == (owner, approver_client)
        and job.get("execution_id") == proposal.execution_id
        and job.get("device_id") == proposal.device_id
        and job.get("audience") == proposal.audience
        and job.get("tool") == "shell.exec"
        and job.get("profile") == "FULL_CONTROL"
        and _arguments_json(job.get("arguments")) == proposal.arguments_json
        and type(job.get("expires_at")) is int
        and now < job["expires_at"] <= proposal.expires_at
        and type(job.get("issued_at")) is int
        and 0 <= now - job["issued_at"] < 60
        and 0 < job["expires_at"] - job["issued_at"] <= 60
    )


class OwnerJobProposals:
    def __init__(self):
        self._pending: dict[str, Proposal] = {}
        # Keep only redacted lifecycle metadata, never command arguments.
        self._terminal: dict[str, tuple[str, str, str, int]] = {}
        self._lock = threading.Lock()

    def _retire(self, proposal: Proposal, status: str, now: int) -> None:
        self._pending.pop(proposal.execution_id, None)
        self._terminal[proposal.execution_id] = (
            proposal.owner,
            proposal.requester_client,
            status,
            now + TERMINAL_TTL,
        )
        while len(self._terminal) > MAX_TERMINAL:
            self._terminal.pop(next(iter(self._terminal)))

    def _expire(self, now: int) -> None:
        for key, (_, _, _, expiry) in list(self._terminal.items()):
            if expiry <= now:
                del self._terminal[key]
        for key, proposal in list(self._pending.items()):
            if proposal.expires_at <= now:
                self._retire(proposal, "expired", now)

    def create(
        self,
        *,
        owner: str,
        requester_client: str,
        approver_client: str,
        device_id: str,
        audience: str,
        arguments: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        now = int(time.time()) if now is None else now
        proposal = new_proposal(
            owner=owner,
            requester_client=requester_client,
            approver_client=approver_client,
            device_id=device_id,
            audience=audience,
            arguments=arguments,
            now=now,
        )
        with self._lock:
            self._expire(now)
            if len(self._pending) >= MAX_PENDING:
                raise ValueError("proposal queue full")
            self._pending[proposal.execution_id] = proposal
        return proposal.preview()

    def requester_status(
        self,
        *,
        owner: str,
        requester_client: str,
        execution_id: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        # "submitted" only means approval was consumed for dispatch. The helper
        # may reject it; it must never be displayed as successful execution.
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(execution_id)
            if proposal is not None and (proposal.owner, proposal.requester_client) == (
                owner,
                requester_client,
            ):
                return {
                    "execution_id": execution_id,
                    "status": "pending",
                    "proposal_expires_at": proposal.expires_at,
                }
            terminal = self._terminal.get(execution_id)
            if terminal is not None and terminal[:2] == (owner, requester_client):
                return {"execution_id": execution_id, "status": terminal[2]}
            raise ValueError("proposal unavailable")

    def approver_pending(
        self, *, owner: str, approver_client: str, now: int | None = None
    ):
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            return [
                {
                    "execution_id": p.execution_id,
                    "device_id": p.device_id,
                    "tool": "shell.exec",
                    "proposal_expires_at": p.expires_at,
                    "status": "pending",
                }
                for p in self._pending.values()
                if (p.owner, p.approver_client) == (owner, approver_client)
            ][:MAX_PENDING]

    def preview(
        self,
        *,
        owner: str,
        approver_client: str,
        execution_id: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(execution_id)
            if proposal is None or (proposal.owner, proposal.approver_client) != (
                owner,
                approver_client,
            ):
                raise ValueError("proposal unavailable")
            return proposal.preview()

    def deny(
        self,
        *,
        owner: str,
        approver_client: str,
        execution_id: str,
        now: int | None = None,
    ) -> None:
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(execution_id)
            if proposal is None or (proposal.owner, proposal.approver_client) != (
                owner,
                approver_client,
            ):
                raise ValueError("proposal unavailable")
            self._retire(proposal, "denied", now)

    def cancel(
        self,
        *,
        owner: str,
        requester_client: str,
        execution_id: str,
        now: int | None = None,
    ):
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(execution_id)
            if proposal is None or (proposal.owner, proposal.requester_client) != (
                owner,
                requester_client,
            ):
                raise ValueError("proposal unavailable")
            self._retire(proposal, "cancelled", now)

    def consume(
        self,
        *,
        owner: str,
        approver_client: str,
        job: dict[str, Any],
        now: int | None = None,
    ) -> None:
        """Atomically consume a proposal matching exact untrusted routing data.

        This is not signature verification; the helper still checks and consumes
        the independently signed job. If dispatch fails, create a new proposal.
        """
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(job.get("execution_id"))
            if proposal is None or not matches_operation(
                proposal, owner, approver_client, job, now
            ):
                raise ValueError("proposal unavailable or operation mismatch")
            self._retire(proposal, "submitted", now)
