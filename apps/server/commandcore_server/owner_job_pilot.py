"""Disabled-by-default HTTP adapter for the disposable owner-job pilot."""

from __future__ import annotations

import asyncio
import json
import uuid
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

from .auth import FULL_SCOPE, scope_allows
from .owner_job_relay import parse_routing
from .tools import ToolError

MAX_BODY = 96 * 1024


def validate_pilot(settings):
    if not settings.owner_job_pilot_enabled:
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


async def handle_pilot(request: Request, *, settings, authenticate, relay):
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
        or not scope_allows(principal.scopes, FULL_SCOPE)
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
        result = await relay(principal, envelope)
    except ToolError:
        # Do not reflect command output, signed arguments or internal exceptions
        # from failed remote operations in this pilot transport.
        return _response(409, {"error": "owner_job_not_completed"})
    return _response(200, result)
