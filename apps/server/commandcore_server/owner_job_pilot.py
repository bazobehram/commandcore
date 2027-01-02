"""Disabled-by-default HTTP adapter for the disposable owner-job pilot."""

from __future__ import annotations

import asyncio
import json
import uuid
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

from .auth import FULL_SCOPE, STANDARD_SCOPE, owner_approval_scope, scope_allows
from .owner_job_relay import parse_routing
from .owner_job_durable import ProposalStoreUnavailable
from .tools import ToolError

MAX_BODY = 96 * 1024


def validate_pilot(settings):
    if not settings.owner_job_pilot_enabled:
        if settings.owner_job_temporary_pilot_enabled:
            raise RuntimeError(
                "temporary owner-job pilot requires the exact disposable owner-job pilot"
            )
        return
    try:
        device = uuid.UUID(settings.owner_job_pilot_device_id)
        url = urlsplit(settings.public_base_url)
        valid = (
            settings.oauth_enabled
            and not settings.public_bootstrap_enabled
            and not settings.private_owner_subject
            and str(device) == settings.owner_job_pilot_device_id
            and device.version == 4
            and url.scheme == "https"
            and bool(url.hostname)
            and not url.username
            and not url.password
            and not url.path
            and not url.query
            and not url.fragment
            and all(
                value and value != "*" and not any(c.isspace() for c in value)
                for value in (
                    settings.owner_job_pilot_subject,
                    settings.owner_job_pilot_client_id,
                )
            )
        )
    except ValueError:
        valid = False
    if settings.owner_job_temporary_pilot_enabled:
        requester = settings.owner_job_temporary_requester_client_id
        valid = (
            valid
            and bool(requester)
            and requester != "*"
            and not any(c.isspace() for c in requester)
            and requester != settings.owner_job_pilot_client_id
        )
    if not valid:
        raise RuntimeError(
            "owner-job pilot requires exact independent disposable device, OAuth subject and client"
        )


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _response(code, payload):
    return JSONResponse(
        payload,
        status_code=code,
        headers={
            "Cache-Control": "no-store",
            "Vary": "Authorization",
        },
    )


async def handle_pilot(
    request: Request, *, settings, authenticate, relay, proposals=None
):
    # Never allow a controller capability alone to opt a device into the pilot.
    # Exact enrollment must have been independently verified by the operator.
    if not settings.owner_job_pilot_enabled:
        return _response(404, {"error": "not_found"})
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not auth[7:].strip():
        return _response(401, {"error": "unauthorized"})
    principal = authenticate(auth[7:])
    if principal is None or principal.auth_kind != "oauth2":
        return _response(401, {"error": "unauthorized"})
    if (
        principal.issuer != settings.oauth_issuer
        or principal.subject != settings.owner_job_pilot_subject
        or principal.client_id != settings.owner_job_pilot_client_id
        or not (
            owner_approval_scope(principal.scopes)
            if settings.owner_job_temporary_pilot_enabled
            else scope_allows(principal.scopes, FULL_SCOPE)
        )
    ):
        return _response(403, {"error": "forbidden"})
    if (
        request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "application/json"
    ):
        return _response(415, {"error": "json_required"})
    body = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    return _response(413, {"error": "request_too_large"})
                body.extend(chunk)
        envelope = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=_unique)
        job = parse_routing(envelope, audience=settings.public_base_url)
    except (ValueError, TypeError, UnicodeError, RecursionError, TimeoutError):
        return _response(400, {"error": "invalid_request"})
    if job["device_id"] != settings.owner_job_pilot_device_id:
        return _response(403, {"error": "forbidden"})
    try:
        if settings.owner_job_temporary_pilot_enabled:
            if proposals is None:
                return _response(409, {"error": "proposal_store_unavailable"})
            try:
                await asyncio.to_thread(
                    proposals.consume,
                    owner=principal.subject,
                    approver_client=principal.client_id,
                    job=job,
                )
            except ProposalStoreUnavailable:
                return _response(503, {"error": "proposal_store_unavailable"})
            except (ValueError, TypeError, UnicodeError):
                return _response(409, {"error": "proposal_unavailable_or_mismatch"})
            result = await relay(principal, envelope, temporary=True)
        else:
            result = await relay(principal, envelope)
    except ToolError:
        # Do not reflect command output, signed arguments or internal exceptions
        # from failed remote operations in this pilot transport.
        return _response(409, {"error": "owner_job_not_completed"})
    return _response(200, result)


async def handle_temporary_proposal(
    request: Request,
    *,
    settings,
    authenticate,
    proposals,
    execution_id=None,
    requester_status=False,
):
    """Disposable owner-only request and review surface; no signing authority."""
    if (
        not settings.owner_job_pilot_enabled
        or not settings.owner_job_temporary_pilot_enabled
        or proposals is None
    ):
        return _response(404, {"error": "not_found"})
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not auth[7:].strip():
        return _response(401, {"error": "unauthorized"})
    principal = authenticate(auth[7:])
    if principal is None or principal.auth_kind != "oauth2":
        return _response(401, {"error": "unauthorized"})
    if (
        principal.issuer != settings.oauth_issuer
        or principal.subject != settings.owner_job_pilot_subject
    ):
        return _response(403, {"error": "forbidden"})
    if requester_status:
        if (
            request.method != "GET"
            or principal.client_id != settings.owner_job_temporary_requester_client_id
            or not scope_allows(principal.scopes, STANDARD_SCOPE)
        ):
            return _response(403, {"error": "forbidden"})
        try:
            return _response(
                200,
                await asyncio.to_thread(
                    proposals.requester_status,
                    owner=principal.subject,
                    requester_client=principal.client_id,
                    execution_id=execution_id,
                ),
            )
        except ProposalStoreUnavailable:
            return _response(503, {"error": "proposal_store_unavailable"})
        except ValueError:
            return _response(404, {"error": "proposal_unavailable"})
    if request.method == "POST":
        if (
            principal.client_id != settings.owner_job_temporary_requester_client_id
            or not scope_allows(principal.scopes, STANDARD_SCOPE)
        ):
            return _response(403, {"error": "forbidden"})
        if (
            request.headers.get("content-type", "").split(";")[0].strip().lower()
            != "application/json"
        ):
            return _response(415, {"error": "json_required"})
        body = bytearray()
        try:
            async with asyncio.timeout(5):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 64 * 1024:
                        return _response(413, {"error": "request_too_large"})
                    body.extend(chunk)
            data = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=_unique)
            if not isinstance(data, dict) or set(data) != {"arguments"}:
                raise ValueError("invalid proposal")
            result = await asyncio.to_thread(
                proposals.create,
                owner=principal.subject,
                requester_client=principal.client_id,
                approver_client=settings.owner_job_pilot_client_id,
                device_id=settings.owner_job_pilot_device_id,
                audience=settings.public_base_url,
                arguments=data["arguments"],
            )
            return _response(201, result)
        except ProposalStoreUnavailable:
            return _response(503, {"error": "proposal_store_unavailable"})
        except (ValueError, TypeError, UnicodeError, RecursionError, TimeoutError):
            return _response(400, {"error": "invalid_or_full_proposal"})
    if (
        principal.client_id != settings.owner_job_pilot_client_id
        or not owner_approval_scope(principal.scopes)
    ):
        return _response(403, {"error": "forbidden"})
    try:
        if request.method == "GET" and execution_id is None:
            return _response(
                200,
                {
                    "proposals": await asyncio.to_thread(
                        proposals.approver_pending,
                        owner=principal.subject,
                        approver_client=principal.client_id,
                    )
                },
            )
        if request.method == "GET":
            return _response(
                200,
                await asyncio.to_thread(
                    proposals.preview,
                    owner=principal.subject,
                    approver_client=principal.client_id,
                    execution_id=execution_id,
                ),
            )
        if request.method == "DELETE":
            await asyncio.to_thread(
                proposals.deny,
                owner=principal.subject,
                approver_client=principal.client_id,
                execution_id=execution_id,
            )
            return _response(200, {"status": "denied"})
    except ProposalStoreUnavailable:
        return _response(503, {"error": "proposal_store_unavailable"})
    except ValueError:
        return _response(404, {"error": "proposal_unavailable"})
    return _response(405, {"error": "method_not_allowed"})
