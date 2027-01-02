"""Optional, app-free approval for devices already trusting the controller.

This is a first-party account consent route, not an independent cryptographic
signer. It is never eligible for helpers configured to demand independent
authorization, and it never changes a persistent grant or local ceiling.
"""

from __future__ import annotations

import html
import json
import time
from urllib.parse import urlencode

from .auth import FULL_SCOPE, STANDARD_SCOPE, scope_allows
from .owner_job_mcp import OwnerJobMCP
from .owner_job_proposals import PROPOSAL_TTL, OwnerJobProposals
from .security import audit_summary
from .tools import ToolError

BROWSER_APPROVER = "first-party-browser-owner"


def eligible(device):
    caps = device.get("capabilities")
    if not isinstance(caps, dict):
        return False
    return (
        device.get("is_owner") is True
        and not device.get("revoked_at")
        and device.get("status") == "online"
        and device.get("permission_profile") == "STANDARD"
        and device.get("access_max_permission_profile") == "FULL_CONTROL"
        and caps.get("local_max_permission_profile") == "FULL_CONTROL"
        and caps.get("privileged_helper") is True
        and caps.get("configured_max_permission_profile", "FULL_CONTROL")
        == "FULL_CONTROL"
        and caps.get("owner_job_authorization_required") is False
        and caps.get("controller_job_authorization_required") is False
    )


class BrowserProposals(OwnerJobProposals):
    def sweep(self):
        with self._lock:
            self._expire(int(time.time()))

    def claim_review(self, owner, execution_id, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            self._expire(now)
            proposal = self._pending.get(execution_id)
            if proposal is None or (proposal.owner, proposal.approver_client) != (
                owner,
                BROWSER_APPROVER,
            ):
                raise ValueError("proposal unavailable")
            self._retire(proposal, "submitted", now)
            return proposal.preview()


class BrowserOwnerConsent(OwnerJobMCP):
    def __init__(self, settings, tools):
        super().__init__(settings, tools, BrowserProposals())

    def _pilot_subject_allowed(self, principal):
        subject = self.settings.owner_account_consent_pilot_subject
        return not subject or principal.subject == subject

    def _device_eligible(self, principal, device):
        pilot_device = self.settings.owner_account_consent_pilot_device_id
        return bool(
            self._pilot_subject_allowed(principal)
            and (not pilot_device or device.get("id") == pilot_device)
            and eligible(device)
        )

    def authorized(self, principal):
        return bool(
            self.settings.owner_account_consent_enabled
            and self._pilot_subject_allowed(principal)
            and principal.auth_kind == "oauth2"
            and principal.issuer == self.settings.oauth_issuer
            and principal.client_id
            not in (
                "",
                "unknown",
                "oauth-client",
                BROWSER_APPROVER,
                self.settings.panel_oauth_client_id,
            )
            and scope_allows(principal.scopes, STANDARD_SCOPE)
        )

    def _present(self, result, preview=None, device=None):
        out = super()._present(result, preview, device)
        out["approval_requires_independent_signer"] = False
        out["approval_method"] = "authenticated_owner_session"
        if out["status"] == "pending":
            out["message"] = (
                "Administrator approval pending. The device owner must review the exact "
                "command in CommandCore's authenticated confirmation page. No command ran. "
                + out["review_url"]
            )
            if preview is not None:
                out["message"] += (
                    f" Device: {out['device_label']}; command preview: {out['command_preview']['command'] or 'review exact command in browser'}."
                )

        elif out["status"] == "submitted":
            out["message"] = (
                "Owner approval consumed for dispatch; not proof of execution."
            )
        return out

    async def call(self, principal, name, args):
        if name != "owner_jobs.request":
            response = await super().call(principal, name, args)
            if name == "owner_jobs.status" and response["status"] == "submitted":
                for job in self.tools.db.list_jobs(principal.subject, limit=100):
                    if job["execution_id"] == response["execution_id"]:
                        response["job_status"] = job["status"]
                        response["exit_code"] = job["exit_code"]
                        response["message"] = (
                            f"Execution status: {job['status']}; exit code: {job['exit_code']}."
                        )
                        break
            return response
        if not self.authorized(principal):
            raise ToolError("unknown_tool")
        try:
            now = int(time.time())
            if (
                principal.expires_at is None
                or principal.expires_at < now + PROPOSAL_TTL
                or not isinstance(args, dict)
                or ("device_id" in args) == ("selection_id" in args)
                or set(args)
                - {"device_id", "selection_id", "command", "timeout_ms", "cwd"}
                or any(
                    not isinstance(args[k], str) or not 1 <= len(args[k]) <= 128
                    for k in ("device_id", "selection_id")
                    if k in args
                )
            ):
                raise ValueError("invalid or expiring request")
            device = self.tools._resolve_device(principal, args)
            if (
                not self._device_eligible(principal, device)
                or self.tools._effective_device_profile(principal, device) != "STANDARD"
            ):
                raise ToolError("temporary_owner_job_not_eligible")
            self._review_url("fixture")
            proposal = self.proposals.create(
                owner=principal.subject,
                requester_client=principal.client_id,
                approver_client=BROWSER_APPROVER,
                device_id=device["id"],
                audience=self.settings.public_base_url,
                arguments={
                    k: v
                    for k, v in args.items()
                    if k not in ("device_id", "selection_id")
                },
                now=now,
            )
            return self._present(
                {
                    "execution_id": proposal["execution_id"],
                    "status": "pending",
                    "proposal_expires_at": proposal["proposal_expires_at"],
                },
                proposal,
                device,
            )
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError) as exc:
            raise ToolError("approval_request_unavailable") from exc

    def review(self, principal, execution_id):
        if principal.auth_kind != "oauth2-panel" or not scope_allows(
            principal.scopes, FULL_SCOPE
        ):
            raise ValueError("owner session required")
        proposal = self.proposals.preview(
            owner=principal.subject,
            approver_client=BROWSER_APPROVER,
            execution_id=execution_id,
        )
        device = self.tools.db.get_accessible_device(
            principal.subject, proposal["device_id"]
        )
        if not device or not self._device_eligible(principal, device):
            raise ValueError("device no longer eligible")
        return proposal, device

    async def approve(self, principal, execution_id, session_valid):
        self.review(principal, execution_id)
        proposal = self.proposals.claim_review(principal.subject, execution_id)

        def current_device():
            if not session_valid() or time.time() >= proposal["proposal_expires_at"]:
                return None
            device = self.tools.db.get_accessible_device(
                principal.subject, proposal["device_id"]
            )
            return (
                device if device and self._device_eligible(principal, device) else None
            )

        device = current_device()
        if device is None:
            raise ValueError("approval no longer eligible")
        # Existing legacy controller-trusting helper, one operation only.
        # No persistent profile update and no independent-key policy bypass.
        from .activity import source

        # Persist approval before dispatch. If audit storage is unavailable, fail closed.
        self.tools.db.add_audit(
            user_id=principal.subject,
            client_id=BROWSER_APPROVER,
            device_id=proposal["device_id"],
            tool="owner_consent.approve",
            args_summary=audit_summary(proposal["arguments"]),
            execution_id=execution_id,
            status="approved",
            duration_ms=0,
            exit_code=None,
            risk_class="critical",
        )
        token = source.set({"auth_kind": "oauth2-panel", "client_id": BROWSER_APPROVER})
        try:
            return await self.tools.agents.dispatch(
                owner_id=principal.subject,
                device={**device, "permission_profile": "FULL_CONTROL"},
                tool="shell.exec",
                arguments=proposal["arguments"],
                timeout_ms=proposal["arguments"]["timeout_ms"],
                approved_execution_id=execution_id,
                browser_consent_guard=lambda: current_device() is not None,
            )
        finally:
            source.reset(token)

    def deny(self, principal, execution_id):
        self.review(principal, execution_id)
        self.proposals.deny(
            owner=principal.subject,
            approver_client=BROWSER_APPROVER,
            execution_id=execution_id,
        )


def review_page(execution_id, proposal=None, device=None, csrf=None, message=None):
    e = lambda value: html.escape(str(value), quote=True)
    body = ""
    if message:
        body = f"<p role='status'>{e(message)}</p>"
    elif proposal is None:
        login = "/auth/login?" + urlencode({"return_to": "approval:" + execution_id})
        body = f"<p>Sign in as the device owner to review this request.</p><a href='{e(login)}'>Sign in</a>"
    else:
        args = e(
            json.dumps(
                proposal["arguments"], ensure_ascii=True, indent=2, sort_keys=True
            )
        )
        body = f"""<p>Device: {e(device.get("display_name", ""))} ({e(device["id"])})</p>
        <p>Administrator operation. It may change the machine permanently.
        Your standing permission remains STANDARD.</p><pre>{args}</pre>
        <form method='post' action='/owner-approval'>
        <input type='hidden' name='execution_id' value='{e(execution_id)}'>
        <input type='hidden' name='csrf' value='{e(csrf)}'>
        <button name='decision' value='deny'>Deny</button>
        <button name='decision' value='approve'>Approve once</button></form>"""
    return (
        """<!doctype html><html><head><meta charset='utf-8'>
    <meta name='viewport' content='width=device-width,initial-scale=1'>
    <meta name='color-scheme' content='light dark'><title>CommandCore confirmation</title>
    <style>body{font:16px system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem;color:CanvasText;background:Canvas}
    pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid GrayText;padding:1rem}
    button{font:inherit;padding:.65rem;margin:.25rem;border-radius:.4rem} button[value=approve]{background:#087d81;color:white}</style>
    </head><body><h2>Administrator approval</h2>"""
        + body
        + "</body></html>"
    )
