"""MCP presentation/requests for the disabled independent owner-job pilot.

No MCP tool approves or executes a privileged proposal. A model can request,
read its own redacted status, or cancel its own outstanding request. Only the
independently authenticated signer can review/sign and relay an exact operation.
"""

from __future__ import annotations

import asyncio
import html
import uuid
from urllib.parse import urlencode, urlsplit

from .auth import STANDARD_SCOPE, scope_allows
from .owner_job_capabilities import temporary_pilot_device_eligible
from .owner_job_durable import ProposalStoreUnavailable
from .shell_receipt import _cc_safe_shell_display
from .tools import ToolError

APPROVAL_UI_URI = "ui://commandcore/owner-approval-request-v1.html"
APPROVAL_TOOL_NAMES = frozenset(
    {"owner_jobs.request", "owner_jobs.status", "owner_jobs.cancel"}
)


def _definition(name, title, description, properties, required, read_only=False):
    schemes = [{"type": "oauth2", "scopes": [STANDARD_SCOPE]}]
    return {
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
        "securitySchemes": schemes,
        "_meta": {"securitySchemes": schemes},
        "annotations": {
            "title": title,
            "readOnlyHint": read_only,
            "destructiveHint": False,
            "idempotentHint": read_only,
            "openWorldHint": False,
        },
    }


APPROVAL_DEFINITIONS = [
    _definition(
        "owner_jobs.request",
        "Request one-time administrator approval",
        "Ask the authenticated device owner to authorize one exact short command on the selected eligible device. "
        "Does not elevate, sign or execute anything. Present the pending request and wait for the owner's confirmation in the trusted review surface. "
        "Never retry a command as administrator without a new verified approval.",
        {
            "device_id": {"type": "string", "description": "Exact enrolled device ID."},
            "selection_id": {
                "type": "string",
                "description": "Exact device selection handle.",
            },
            "command": {"type": "string", "minLength": 1, "maxLength": 8192},
            "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10000},
            "cwd": {"type": "string", "maxLength": 4096},
        },
        ["command", "timeout_ms"],
    ),
    _definition(
        "owner_jobs.status",
        "Check administrator approval",
        "Read the original requester's redacted one-use approval status. Submitted means consumed for dispatch, not proof of execution.",
        {"execution_id": {"type": "string", "minLength": 36, "maxLength": 36}},
        ["execution_id"],
        read_only=True,
    ),
    _definition(
        "owner_jobs.cancel",
        "Cancel pending administrator approval",
        "Cancel your own outstanding request without granting any authority. Does not affect a request already consumed for dispatch.",
        {"execution_id": {"type": "string", "minLength": 36, "maxLength": 36}},
        ["execution_id"],
    ),
]


class OwnerJobMCP:
    def __init__(self, settings, tools, proposals):
        self.settings = settings
        self.tools = tools
        self.proposals = proposals

    def authorized(self, principal):
        s = self.settings
        return bool(
            s.owner_job_pilot_enabled
            and s.owner_job_temporary_pilot_enabled
            and self.proposals is not None
            and principal.auth_kind == "oauth2"
            and principal.issuer == s.oauth_issuer
            and principal.subject == s.owner_job_pilot_subject
            and principal.client_id == s.owner_job_temporary_requester_client_id
            and principal.client_id != s.owner_job_pilot_client_id
            and scope_allows(principal.scopes, STANDARD_SCOPE)
        )

    def _review_url(self, execution_id):
        origin = urlsplit(self.settings.public_base_url)
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.path
            or origin.query
            or origin.fragment
        ):
            raise ToolError("invalid_approval_origin")
        return (
            self.settings.public_base_url
            + "/owner-approval?"
            + urlencode({"execution_id": execution_id})
        )

    def render_card(self, source):
        self._review_url("fixture")
        marker = "__COMMANDCORE_APPROVAL_ORIGIN__"
        if source.count(marker) != 1:
            raise ValueError("invalid owner approval UI origin marker")
        return source.replace(
            marker, html.escape(self.settings.public_base_url, quote=True)
        )

    @staticmethod
    def _execution_id(args):
        if not isinstance(args, dict) or set(args) != {"execution_id"}:
            raise ValueError("invalid request identity")
        raw = args["execution_id"]
        if not isinstance(raw, str):
            raise TypeError("invalid request identity")
        i = uuid.UUID(raw)
        if i.version != 4 or str(i) != raw:
            raise ValueError("invalid request identity")
        return raw

    def _present(self, result, preview=None, device=None):
        key = result["execution_id"]
        status = result["status"]
        out = {
            "approval_receipt_version": 1,
            "execution_id": key,
            "status": status,
            "grants_permission": False,
            "approval_requires_independent_signer": True,
            "execution_confirmed": False,
        }
        if status == "pending":
            out["proposal_expires_at"] = result["proposal_expires_at"]
            out["review_url"] = self._review_url(key)
            out["message"] = (
                "Administrator approval pending. Review/approve once in the independently authenticated "
                "CommandCore signer; no administrator action has run. "
                f"Request {key}. Review: {out['review_url']}"
            )
        else:
            out["message"] = {
                "submitted": "Signed proposal consumed for dispatch; this is not confirmation that the operation succeeded.",
                "denied": "The independent approver denied the request. No further approval can use it.",
                "cancelled": "The pending request was cancelled; no approval can use it.",
                "expired": "The request expired; a fresh request is required.",
            }.get(status, "Approval status unavailable.")
        if preview is not None:
            safe = _cc_safe_shell_display(preview["arguments"])
            out["command_preview"] = safe
            out["timeout_ms"] = preview["arguments"]["timeout_ms"]
            out["device_id"] = preview["device_id"]
            # Device label only; never put arbitrary device output into a link.
            out["device_label"] = str(device.get("display_name") or device["id"])[:80]
            out["operation"] = "shell.exec"
            out["message"] += (
                f" Device: {out['device_label']}; timeout: {out['timeout_ms']} ms. Command preview: {safe['command'] or 'withheld; review exact in signer'}."
            )
        return out

    async def call(self, principal, name, args):
        if not self.authorized(principal):
            raise ToolError("unknown_tool", "Tool unavailable on this MCP surface")
        try:
            if name == "owner_jobs.request":
                if (
                    not isinstance(args, dict)
                    or set(args)
                    - {"device_id", "selection_id", "command", "timeout_ms", "cwd"}
                    or ("device_id" in args) == ("selection_id" in args)
                    or any(
                        not isinstance(args[k], str) or not 1 <= len(args[k]) <= 128
                        for k in ("device_id", "selection_id")
                        if k in args
                    )
                ):
                    raise ValueError("invalid proposal arguments")
                device = self.tools._resolve_device(principal, args)
                if (
                    device["id"] != self.settings.owner_job_pilot_device_id
                    or device.get("is_owner") is not True
                    or device.get("status") != "online"
                    or self.tools._non_oauth_device_profile(device) != "STANDARD"
                    or self.tools._effective_device_profile(principal, device)
                    != "STANDARD"
                    or not temporary_pilot_device_eligible(device)
                ):
                    raise ToolError(
                        "temporary_owner_job_not_eligible",
                        "Device is not eligible for independent temporary approval",
                    )
                # Validate fixed origin before creating a proposal.
                self._review_url("fixture")
                p = await asyncio.to_thread(
                    self.proposals.create,
                    owner=principal.subject,
                    requester_client=principal.client_id,
                    approver_client=self.settings.owner_job_pilot_client_id,
                    device_id=device["id"],
                    audience=self.settings.public_base_url,
                    arguments={
                        k: v
                        for k, v in args.items()
                        if k not in ("device_id", "selection_id")
                    },
                )
                return self._present(
                    {
                        "execution_id": p["execution_id"],
                        "status": "pending",
                        "proposal_expires_at": p["proposal_expires_at"],
                    },
                    p,
                    device,
                )
            key = self._execution_id(args)
            if name == "owner_jobs.status":
                x = await asyncio.to_thread(
                    self.proposals.requester_status,
                    owner=principal.subject,
                    requester_client=principal.client_id,
                    execution_id=key,
                )
                return self._present(x)
            if name == "owner_jobs.cancel":
                await asyncio.to_thread(
                    self.proposals.cancel,
                    owner=principal.subject,
                    requester_client=principal.client_id,
                    execution_id=key,
                )
                return self._present({"execution_id": key, "status": "cancelled"})
            raise ToolError("unknown_tool")
        except ProposalStoreUnavailable as exc:
            raise ToolError(
                "proposal_store_unavailable", "Approval queue unavailable"
            ) from exc
        except (ValueError, TypeError, UnicodeError, KeyError, AttributeError) as exc:
            raise ToolError(
                "approval_request_unavailable",
                "Invalid, unavailable or mismatched approval request",
            ) from exc
