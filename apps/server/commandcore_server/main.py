from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qs, urlsplit

import uvicorn
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    WebSocket,
)
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__, build_sha
from .account_owner_consent import BrowserOwnerConsent, review_page
from .agent_gateway import AgentManager
from .auth import (
    ADMIN_SCOPE,
    ALL_SCOPES,
    FULL_SCOPE,
    OWNER_APPROVAL_SCOPE,
    OAuthSettings,
    OAuthVerifier,
    scope_allows,
)
from .config import Settings
from .db import Database, token_hash
from .fleet import FleetRolloutService
from .mcp import MCPHandler
from .metrics import Metrics
from .models import Principal
from .owner_job_durable import ProposalStoreUnavailable, build_owner_job_proposals
from .owner_job_mcp import OwnerJobMCP
from .owner_job_pilot import handle_pilot, handle_temporary_proposal, validate_pilot
from .private_owner import owner_allowed
from .security import (
    audit_summary,
    constant_time_token_equal,
    issue_panel_session,
    panel_session_claims,
)
from .tools import CORE_TOOL_DEFINITIONS, TOOL_DEFINITIONS, ToolError, ToolService
from .update_policy import manual_update_info
from .web_assets import web_asset, web_page

settings = Settings()
settings.validate()
validate_pilot(settings)
if settings.owner_account_consent_enabled and (
    settings.owner_job_pilot_enabled
    or settings.owner_job_temporary_pilot_enabled
    or not settings.oauth_enabled
    or settings.public_bootstrap_enabled
    or not settings.panel_oauth_client_id
    or not settings.panel_cookie_secure
    or not settings.public_base_url.startswith("https://")
):
    raise RuntimeError(
        "browser owner consent requires secure, separate OAuth panel mode"
    )
owner_job_proposals = build_owner_job_proposals(settings)
db = Database(settings.db_path)
metrics = Metrics()
agents = AgentManager(db, metrics, settings.max_job_output_bytes)
tools = ToolService(
    db,
    agents,
    settings.selection_ttl_seconds,
    public_base_url=settings.public_base_url,
)
owner_job_mcp = (
    OwnerJobMCP(settings, tools, owner_job_proposals)
    if owner_job_proposals is not None
    else BrowserOwnerConsent(settings, tools)
    if settings.owner_account_consent_enabled
    else None
)
visible_tools = TOOL_DEFINITIONS
visible_core_tools = CORE_TOOL_DEFINITIONS
fleet = FleetRolloutService(db, agents)
_mcp_icon_url = (
    settings.public_base_url.rstrip("/")
    + "/mcp/commandcore-mcp-icon.png?v="
    + hashlib.sha256(web_asset("commandcore-mcp-icon.png").read_bytes()).hexdigest()[
        :16
    ]
)
branding_icons = [
    {
        "src": _mcp_icon_url,
        "mimeType": "image/png",
        "sizes": ["512x512"],
        "theme": "light",
    },
    {
        "src": _mcp_icon_url,
        "mimeType": "image/png",
        "sizes": ["512x512"],
        "theme": "dark",
    },
    {
        "src": _mcp_icon_url,
        "mimeType": "image/png",
        "sizes": ["512x512"],
    },
]
mcp = MCPHandler(
    tools,
    metrics,
    __version__,
    lambda scope: (
        _www_authenticate(
            scope,
            error="insufficient_scope",
            error_description="Additional authorization is required for this tool",
        )
        if settings.oauth_enabled
        else None
    ),
    definitions=visible_tools,
    icons=branding_icons,
    owner_job_mcp=owner_job_mcp,
)
oauth_verifier = (
    OAuthVerifier(
        OAuthSettings(
            issuer=settings.oauth_issuer,
            audience=settings.oauth_audience,
            jwks_url=settings.oauth_jwks_url,
            algorithms=settings.oauth_algorithms,
        )
    )
    if settings.oauth_enabled
    else None
)
core_mcp = MCPHandler(
    tools,
    metrics,
    __version__,
    mcp.scope_challenge,
    definitions=visible_core_tools,
    name="CommandCore Core",
    icons=branding_icons,
    owner_job_mcp=owner_job_mcp,
)


class EnrollmentRequest(BaseModel):
    token: str
    display_name: str = Field(min_length=1, max_length=120)
    hostname: str = Field(min_length=1, max_length=255)
    platform: str = Field(min_length=1, max_length=80)
    architecture: str = Field(min_length=1, max_length=80)
    agent_version: str = Field(min_length=1, max_length=40)
    protocol_version: str = Field(min_length=1, max_length=20)
    public_key_b64: str
    capabilities: dict[str, Any] = Field(default_factory=dict)


class PermissionRequest(BaseModel):
    profile: str


class PanelLoginRequest(BaseModel):
    token: str


class DeviceUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    tags: list[str] | None = None


class DeviceGrantRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=255)
    max_permission_profile: str = Field(default="READ_ONLY")


class FleetRolloutRequest(BaseModel):
    target_version: str = Field(min_length=1, max_length=80)
    manifest_url: str = Field(min_length=8, max_length=2048)
    device_ids: list[str] = Field(min_length=1, max_length=500)
    canary_count: int = Field(default=1, ge=1, le=50)
    ring_size: int = Field(default=5, ge=1, le=100)
    stop_on_failure: bool = True


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return authorization[7:]


def _same_origin(request: Request) -> bool:
    fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
    if fetch_site and fetch_site not in {"same-origin", "none"}:
        return False
    origin = request.headers.get("origin")
    if not origin:
        return fetch_site == "same-origin"
    try:
        parsed_origin = urlsplit(origin)
        expected_origin = urlsplit(settings.public_base_url)
        origin_host = parsed_origin.netloc.lower()
    except ValueError:
        return False
    return bool(
        origin_host
        and origin_host == expected_origin.netloc.lower()
        and parsed_origin.scheme == expected_origin.scheme
        and not parsed_origin.username
        and not parsed_origin.password
        and parsed_origin.path in {"", "/"}
        and not parsed_origin.query
        and not parsed_origin.fragment
    )


def _resource_metadata_url() -> str:
    parts = urlsplit(settings.mcp_base_url)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource"
    return (
        settings.public_base_url.rstrip("/") + "/.well-known/oauth-protected-resource"
    )


def _public_discovery_scopes() -> tuple[str, ...]:
    if settings.oauth_discovery_scopes is not None:
        return settings.oauth_discovery_scopes
    return tuple(scope for scope in ALL_SCOPES if scope != ADMIN_SCOPE)


def _www_authenticate(
    scope: str = "commandcore:read",
    *,
    error: str | None = None,
    error_description: str | None = None,
) -> str:
    if settings.oauth_enabled:
        challenge = (
            f'Bearer resource_metadata="{_resource_metadata_url()}", scope="{scope}"'
        )
        if error:
            challenge += f', error="{error}"'
        if error_description:
            challenge += f', error_description="{error_description}"'
        return challenge
    return 'Bearer realm="CommandCore"'


def _authenticate_bearer(
    token: str | None, client_hint: str | None = None, *, owner_job_route: bool = False
) -> Principal | None:
    if token is None:
        return None
    if constant_time_token_equal(token, settings.api_token):
        if not settings.public_bootstrap_enabled:
            return None
        return Principal(
            settings.bootstrap_subject,
            client_hint or "http-api",
            "bootstrap-bearer",
            ALL_SCOPES,
        )
    if oauth_verifier is not None:
        try:
            principal = oauth_verifier.verify(token)
            # Approval-only tokens and the configured independent temporary
            # signer client cannot authenticate to ordinary REST/MCP endpoints.
            if not owner_job_route and (
                OWNER_APPROVAL_SCOPE in principal.scopes
                or (
                    getattr(settings, "owner_job_temporary_pilot_enabled", False)
                    and principal.client_id == settings.owner_job_pilot_client_id
                )
            ):
                return None
            return (
                principal
                if owner_allowed(settings.private_owner_subject, principal.subject)
                else None
            )
        except Exception:  # noqa: BLE001 - fail-closed boundary or best-effort cleanup
            return None
    return None


def require_principal(
    request: Request,
    authorization: str | None = Header(default=None),
    x_commandcore_client: str | None = Header(default=None),
) -> Principal:
    principal = _authenticate_bearer(_bearer(authorization), x_commandcore_client)
    if principal is not None:
        return principal

    panel_cookie = request.cookies.get(settings.panel_cookie_name)
    if panel_cookie:
        claims = panel_session_claims(
            secret=settings.session_secret, token=panel_cookie
        )
        if claims:
            if not owner_allowed(
                settings.private_owner_subject, str(claims.get("sub", ""))
            ):
                raise HTTPException(403, "private_instance_access_denied")
            if request.method not in SAFE_METHODS and not _same_origin(request):
                raise HTTPException(403, "cross-origin panel mutation denied")
            kind = str(claims.get("auth_kind", "panel-cookie"))
            scopes = (
                tuple(claims.get("scopes") or ())
                if kind == "oauth2-panel"
                else ALL_SCOPES
            )
            if kind == "oauth2-panel" and OWNER_APPROVAL_SCOPE in scopes:
                raise HTTPException(403, "approval-only scope is not a panel session")
            if (
                kind == "oauth2-panel"
                and request.method not in SAFE_METHODS
                and not request.headers.get("origin")
                and request.headers.get("sec-fetch-site") != "same-origin"
            ):
                raise HTTPException(403, "panel origin required")
            return Principal(
                str(claims["sub"]),
                x_commandcore_client or "web-panel",
                kind,
                scopes,
                settings.oauth_issuer if kind == "oauth2-panel" else "",
            )

    invalid_token = _bearer(authorization) is not None
    raise HTTPException(
        status_code=401,
        detail="unauthorized",
        headers={
            "WWW-Authenticate": _www_authenticate(
                error="invalid_token" if invalid_token else None,
                error_description=(
                    "The access token is invalid or expired" if invalid_token else None
                ),
            )
        },
    )


def require_admin(principal: Principal = Depends(require_principal)) -> Principal:
    if principal.auth_kind in {"bootstrap-bearer", "panel-cookie"} or scope_allows(
        principal.scopes, ADMIN_SCOPE
    ):
        return principal
    raise HTTPException(status_code=403, detail="admin scope required")


def _owned_device(
    principal: Principal, device_id: str, *, allow_revoked: bool = True
) -> dict[str, Any]:
    device = db.get_device(device_id)
    if not device or device["owner_id"] != principal.subject:
        raise HTTPException(404, "device not found")
    if not allow_revoked and device["revoked_at"]:
        raise HTTPException(409, "device revoked")
    return device


def _accessible_device(
    principal: Principal, device_id: str, *, allow_revoked: bool = True
) -> dict[str, Any]:
    device = db.get_accessible_device(principal.subject, device_id)
    if not device:
        raise HTTPException(404, "device not found")
    if not allow_revoked and device["revoked_at"]:
        raise HTTPException(409, "device revoked")
    return device


def _audit_admin(
    principal: Principal,
    *,
    tool: str,
    device_id: str | None,
    arguments: dict[str, Any],
    status: str = "ok",
    risk: str = "medium",
) -> None:
    db.add_audit(
        user_id=principal.subject,
        client_id=principal.client_id,
        device_id=device_id,
        tool=tool,
        args_summary=audit_summary(arguments),
        execution_id=None,
        status=status,
        duration_ms=0,
        exit_code=None,
        risk_class=risk,
    )


async def heartbeat_monitor() -> None:
    while True:
        await asyncio.sleep(max(5, settings.heartbeat_timeout_seconds // 3))
        db.expire_stale_devices(time.time() - settings.heartbeat_timeout_seconds)


async def owner_job_queue_cleanup():
    # The pilot queue has no command retention beyond its short pending TTL.
    warned = False
    while True:
        try:
            queue = (
                owner_job_mcp.proposals
                if isinstance(owner_job_mcp, BrowserOwnerConsent)
                else owner_job_proposals
            )
            await asyncio.to_thread(queue.sweep)
            warned = False
        except ProposalStoreUnavailable:
            if not warned:
                logging.getLogger(__name__).warning(
                    "Temporary owner-job queue cleanup unavailable"
                )
                warned = True
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(app: FastAPI):
    tasks = [asyncio.create_task(heartbeat_monitor())]
    if owner_job_proposals is not None or isinstance(
        owner_job_mcp, BrowserOwnerConsent
    ):
        tasks.append(asyncio.create_task(owner_job_queue_cleanup()))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass
        await agents.close_all_for_restart()


app = FastAPI(title="CommandCore", version=__version__, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    if settings.public_base_url.startswith("https://"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith(("/auth", "/enroll", "/api", "/mcp", "/recovery")):
        response.headers["Cache-Control"] = "no-store"
    return response


from .distribution import install_distribution_routes, resolve_published_update_feed
from .legal_pages import install_legal_pages

install_distribution_routes(
    app,
    os.getenv("COMMANDCORE_DISTRIBUTION_DIR", ""),
    public_base_url=settings.public_base_url,
)
install_legal_pages(app, os.getenv("COMMANDCORE_LEGAL_PAGES_DIR", ""))

from .onboarding_routes import install_routes

enrollment_service = install_routes(
    app,
    db,
    settings,
    require_principal,
    _same_origin,
    oauth_verifier,
    web_asset("onboarding.html"),
    agents,
)


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
@app.get("/.well-known/oauth-protected-resource/mcp/core")
async def oauth_protected_resource() -> JSONResponse:
    if not settings.oauth_enabled:
        return JSONResponse({"error": "oauth_not_configured"}, status_code=404)
    return JSONResponse(
        {
            "resource": settings.mcp_base_url,
            "authorization_servers": list(
                settings.oauth_authorization_servers or (settings.oauth_issuer,)
            ),
            "scopes_supported": list(_public_discovery_scopes()),
            "bearer_methods_supported": ["header"],
            "resource_name": "CommandCore MCP",
        }
    )


@app.get("/healthz")
async def healthz() -> JSONResponse:
    build = build_sha()
    return JSONResponse(
        {
            "status": "ok",
            "version": __version__,
            **({"build": build} if build else {}),
            "agents_online": await agents.count(),
        },
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/session")
async def panel_login(req: PanelLoginRequest, request: Request) -> JSONResponse:
    if (
        request.headers.get("origin")
        or (
            request.headers.get("sec-fetch-site")
            and request.headers.get("sec-fetch-site", "").lower()
            not in {"same-origin", "none"}
        )
    ) and not _same_origin(request):
        return JSONResponse({"error": "cross-origin login denied"}, status_code=403)
    peer = request.client.host if request.client else "unknown"
    try:
        enrollment_service.rate_limit(peer, "panel-session-login", 20)
    except ValueError:
        return JSONResponse(
            {"error": "rate_limited"},
            status_code=429,
            headers={"Retry-After": "60"},
        )
    if not settings.public_bootstrap_enabled or not constant_time_token_equal(
        req.token, settings.api_token
    ):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    session = issue_panel_session(
        secret=settings.session_secret,
        subject=settings.bootstrap_subject,
        ttl_seconds=settings.panel_session_ttl_seconds,
    )
    response = JSONResponse(
        {
            "ok": True,
            "subject": settings.bootstrap_subject,
            "expires_in": settings.panel_session_ttl_seconds,
        }
    )
    response.set_cookie(
        settings.panel_cookie_name,
        session,
        httponly=True,
        secure=settings.panel_cookie_secure,
        samesite="strict",
        max_age=settings.panel_session_ttl_seconds,
        path="/",
    )
    return response


@app.get("/api/session")
async def panel_session(
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    build = build_sha()
    return {
        "authenticated": True,
        "subject": principal.subject,
        "client_id": principal.client_id,
        "auth_kind": principal.auth_kind,
        "scopes": list(principal.scopes),
        "version": __version__,
        **({"build": build} if build else {}),
        # The panel and the same-origin Better Auth IdP hold independent
        # sessions. The UI must revoke both; Auth0/other external issuers
        # retain their existing single-cookie logout behavior.
        "identity_signout_required": (
            settings.oauth_enabled
            and settings.oauth_issuer.rstrip("/")
            == settings.public_base_url.rstrip("/") + "/identity/api"
        ),
    }


@app.delete("/api/session")
async def panel_logout(request: Request) -> JSONResponse:
    if not _same_origin(request):
        return JSONResponse(
            {"error": "cross-origin panel mutation denied"}, status_code=403
        )
    response = JSONResponse({"ok": True})
    response.delete_cookie(settings.panel_cookie_name, path="/")
    return response


@app.get("/metrics")
async def prometheus_metrics(
    _: Principal = Depends(require_admin),
) -> PlainTextResponse:
    return PlainTextResponse(
        metrics.render(await agents.count()), media_type="text/plain; version=0.0.4"
    )


@app.get("/")
async def dashboard() -> HTMLResponse:
    web_path = web_asset("index.html")
    if web_path.exists():
        return HTMLResponse(web_page(web_path), headers={"Cache-Control": "no-store"})
    return HTMLResponse("<h1>CommandCore</h1><p>Web assets not found.</p>")


@app.get("/panel.css")
@app.get("/onboarding.css")
@app.get("/legacy-admin.css")
async def panel_styles(request: Request) -> Response:
    path = web_asset(request.url.path.lstrip("/"))
    return Response(
        path.read_text(encoding="utf-8"),
        media_type="text/css",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/commandcore-mark.svg")
@app.get("/commandcore-octopus.svg")
@app.get("/commandcore-logo.webp")
@app.get("/commandcore-icon.png")
@app.get("/commandcore-mcp-icon.png")
@app.get("/mcp/commandcore-mcp-icon.png")
@app.get("/commandcore-mark-light.png")
@app.get("/commandcore-mark-dark.png")
@app.get("/brand/commandcore-mark-light.png")
@app.get("/brand/commandcore-mark-dark.png")
@app.get("/commandcore-wordmark.png")
async def commandcore_logo(request: Request) -> Response:
    path = web_asset(request.url.path.rsplit("/", 1)[-1])
    return Response(
        path.read_bytes(),
        media_type={
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".webp": "image/webp",
        }[path.suffix],
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/panel.js")
@app.get("/onboarding.js")
@app.get("/legacy-admin.js")
async def panel_script(request: Request) -> Response:
    path = web_asset(request.url.path.lstrip("/"))
    return Response(
        path.read_text(encoding="utf-8"),
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/admin")
async def recovery_dashboard(_: Principal = Depends(require_admin)) -> HTMLResponse:
    path = web_asset("legacy-admin.html")
    return HTMLResponse(web_page(path), headers={"Cache-Control": "no-store"})


@app.get("/api/overview")
async def api_overview(
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    snapshot = db.overview(principal.subject)
    visible_ids = {
        d["id"]
        for d in db.list_accessible_devices(principal.subject)
        if d["status"] != "revoked"
    }
    online_ids = [d for d in await agents.online_device_ids() if d in visible_ids]
    snapshot.update(
        {
            "version": __version__,
            "agent_protocol_version": "1",
            "connected_sockets": len(online_ids),
            "connected_device_ids": online_ids,
            "mcp_endpoint": settings.mcp_base_url,
            "agent_endpoint": settings.agent_base_url,
        }
    )
    return snapshot


def _panel_can_authorize_full(principal: Principal) -> bool:
    return principal.auth_kind in {"panel-cookie", "bootstrap-bearer"} or scope_allows(
        principal.scopes, "commandcore:full"
    )


def _resolved_update_feed_for_device(device: dict[str, Any]) -> tuple[str, str]:
    platform = (
        str(
            device.get("platform")
            or (device.get("capabilities") or {}).get("platform")
            or "linux"
        )
        .strip()
        .lower()
    )
    dist_dir = os.getenv("COMMANDCORE_DISTRIBUTION_DIR", "").strip()
    published = resolve_published_update_feed(
        dist_dir, settings.public_base_url, platform=platform
    )
    if settings.agent_update_manifest_url:
        if (
            platform == "windows"
            and published
            and published[0] == settings.recommended_agent_version
        ):
            return published
        return settings.recommended_agent_version, settings.agent_update_manifest_url
    if published:
        return published
    return settings.recommended_agent_version, ""


def _decorate_agent_update(
    device: dict[str, Any], *, connected: bool, principal: Principal
) -> None:
    device["connected"] = connected
    target_version, manifest_url = _resolved_update_feed_for_device(device)
    device["recommended_agent_version"] = target_version
    info = manual_update_info(
        device,
        target_version=target_version,
        manifest_url=manifest_url,
        connected=connected,
        operator_full=_panel_can_authorize_full(principal),
    )
    device["agent_update"] = info
    device["agent_update_available"] = info["available"]
    # Don't leak release manifest URLs to untrusted panel inputs. All update
    # dispatches use the configured server URL, never a client-submitted URL.


@app.get("/api/devices")
async def api_devices(
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    connected = set(await agents.online_device_ids())
    devices = [
        d
        for d in db.list_accessible_devices(principal.subject)
        if d["status"] != "revoked"
    ]
    for device in devices:
        _decorate_agent_update(
            device, connected=device["id"] in connected, principal=principal
        )
    published_linux = resolve_published_update_feed(
        os.getenv("COMMANDCORE_DISTRIBUTION_DIR", "").strip(),
        settings.public_base_url,
        platform="linux",
    )
    top_recommended = (
        published_linux[0]
        if (published_linux and not settings.agent_update_manifest_url)
        else settings.recommended_agent_version
    )
    return {
        "devices": devices,
        "recommended_agent_version": top_recommended,
    }


@app.get("/api/devices/{device_id}")
async def api_device(
    device_id: str, principal: Principal = Depends(require_principal)
) -> dict[str, Any]:
    device = _accessible_device(principal, device_id)
    _decorate_agent_update(
        device,
        connected=device_id in set(await agents.online_device_ids()),
        principal=principal,
    )
    device["active_jobs"] = db.list_jobs(
        principal.subject, active_only=True, device_id=device_id, limit=100
    )
    if device.get("is_owner"):
        device["grants"] = db.list_device_grants(principal.subject, device_id)
    return {"device": device}


@app.post("/api/devices/{device_id}/agent-update")
async def start_manual_agent_update(
    device_id: str,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    """Create a user-initiated, signed Agent-only rollout for one owned device."""
    _owned_device(principal, device_id, allow_revoked=False)
    if not _panel_can_authorize_full(principal):
        raise HTTPException(403, "full_control_scope_required")
    device = _accessible_device(principal, device_id, allow_revoked=False)
    target_version, manifest_url = _resolved_update_feed_for_device(device)
    info = manual_update_info(
        device,
        target_version=target_version,
        manifest_url=manifest_url,
        connected=device_id in set(await agents.online_device_ids()),
        operator_full=_panel_can_authorize_full(principal),
    )
    if not info["can_start"]:
        raise HTTPException(
            status_code=409,
            detail={"error": "manual_update_unavailable", "reasons": info["blockers"]},
        )
    # Prevent overlapping release transitions on one machine.
    for existing in db.list_fleet_rollouts(principal.subject, limit=50):
        if existing["status"] in {"planned", "running", "paused"}:
            details = db.get_fleet_rollout(principal.subject, existing["id"])
            if details and any(
                item["device_id"] == device_id for item in details["devices"]
            ):
                raise HTTPException(409, "device_update_already_in_progress")
    try:
        rollout = db.create_fleet_rollout(
            owner_id=principal.subject,
            created_by=principal.subject,
            target_version=target_version,
            manifest_url=manifest_url,
            device_ids=[device_id],
            canary_count=1,
            ring_size=1,
            stop_on_failure=True,
        )
    except (KeyError, ValueError) as exc:
        raise HTTPException(409, str(exc)) from exc
    _audit_admin(
        principal,
        tool="admin.device.agent_update_requested",
        device_id=device_id,
        arguments={
            "rollout_id": rollout["id"],
            "target_version": target_version,
        },
        risk="high",
    )
    return {"rollout": rollout}


def _verify_single_device_update(
    principal: Principal, device_id: str, rollout_id: str
) -> dict[str, Any]:
    # Owners need Full Control to progress their own update, but cannot invoke
    # the admin-only bulk fleet endpoints or operate another device's rollout.
    _owned_device(principal, device_id, allow_revoked=False)
    if not _panel_can_authorize_full(principal):
        raise HTTPException(403, "full_control_scope_required")
    rollout = db.get_fleet_rollout(principal.subject, rollout_id)
    members = rollout.get("devices", []) if rollout else []
    if not rollout or len(members) != 1 or members[0]["device_id"] != device_id:
        raise HTTPException(404, "manual_device_update_not_found")
    return rollout


@app.get("/api/devices/{device_id}/agent-update/{rollout_id}")
async def manual_agent_update_status(
    device_id: str,
    rollout_id: str,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    _verify_single_device_update(principal, device_id, rollout_id)
    return {"rollout": fleet.reconcile(principal.subject, rollout_id)}


@app.post("/api/devices/{device_id}/agent-update/{rollout_id}/advance")
async def advance_manual_agent_update(
    device_id: str,
    rollout_id: str,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    _verify_single_device_update(principal, device_id, rollout_id)
    result = await fleet.advance(principal.subject, rollout_id)
    _audit_admin(
        principal,
        tool="admin.device.agent_update.advance",
        device_id=device_id,
        arguments={"rollout_id": rollout_id, "action": result.get("action")},
        risk="high",
    )
    return result


@app.patch("/api/devices/{device_id}")
async def update_device(
    device_id: str,
    req: DeviceUpdateRequest,
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    _owned_device(principal, device_id, allow_revoked=False)
    try:
        ok = db.update_device_metadata(
            principal.subject, device_id, display_name=req.display_name, tags=req.tags
        )
    except ValueError as exc:
        _audit_admin(
            principal,
            tool="admin.device.update",
            device_id=device_id,
            arguments=req.model_dump(exclude_none=True),
            status="error",
        )
        raise HTTPException(400, str(exc)) from exc
    if not ok:
        raise HTTPException(404, "device not found")
    _audit_admin(
        principal,
        tool="admin.device.update",
        device_id=device_id,
        arguments=req.model_dump(exclude_none=True),
        risk="low",
    )
    return {"ok": True, "device": db.get_device(device_id)}


@app.get("/api/devices/{device_id}/grants")
async def list_grants(
    device_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    _owned_device(principal, device_id)
    return {"grants": db.list_device_grants(principal.subject, device_id)}


@app.put("/api/devices/{device_id}/grants")
async def put_grant(
    device_id: str,
    req: DeviceGrantRequest,
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    _owned_device(principal, device_id, allow_revoked=False)
    try:
        ok = db.upsert_device_grant(
            principal.subject,
            device_id,
            req.subject,
            req.max_permission_profile,
            principal.subject,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not ok:
        raise HTTPException(404, "device not found")
    _audit_admin(
        principal,
        tool="admin.device.grant",
        device_id=device_id,
        arguments={
            "subject": req.subject,
            "max_permission_profile": req.max_permission_profile,
        },
        risk="high",
    )
    return {"ok": True, "grants": db.list_device_grants(principal.subject, device_id)}


@app.delete("/api/devices/{device_id}/grants")
async def delete_grant(
    device_id: str, subject: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    _owned_device(principal, device_id)
    if not db.revoke_device_grant(principal.subject, device_id, subject):
        raise HTTPException(404, "grant not found")
    _audit_admin(
        principal,
        tool="admin.device.grant_revoke",
        device_id=device_id,
        arguments={"subject": subject},
        risk="high",
    )
    return {"ok": True}


@app.get("/api/fleet-rollouts")
async def list_fleet_rollouts(
    limit: int = 50, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    return {
        "rollouts": db.list_fleet_rollouts(
            principal.subject, limit=max(1, min(limit, 200))
        )
    }


@app.post("/api/fleet-rollouts")
async def create_fleet_rollout(
    req: FleetRolloutRequest, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    try:
        rollout = db.create_fleet_rollout(
            owner_id=principal.subject,
            created_by=principal.subject,
            target_version=req.target_version,
            manifest_url=req.manifest_url,
            device_ids=req.device_ids,
            canary_count=req.canary_count,
            ring_size=req.ring_size,
            stop_on_failure=req.stop_on_failure,
        )
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit_admin(
        principal,
        tool="admin.fleet.create",
        device_id=None,
        arguments={
            "rollout_id": rollout["id"],
            "target_version": req.target_version,
            "device_count": len(req.device_ids),
        },
        risk="critical",
    )
    return {"rollout": rollout}


@app.get("/api/fleet-rollouts/{rollout_id}")
async def get_fleet_rollout(
    rollout_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    try:
        rollout = fleet.reconcile(principal.subject, rollout_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {"rollout": rollout}


@app.post("/api/fleet-rollouts/{rollout_id}/advance")
async def advance_fleet_rollout(
    rollout_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    try:
        result = await fleet.advance(principal.subject, rollout_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit_admin(
        principal,
        tool="admin.fleet.advance",
        device_id=result.get("device_id"),
        arguments={"rollout_id": rollout_id, "action": result.get("action")},
        risk="critical",
    )
    return result


@app.post("/api/fleet-rollouts/{rollout_id}/resume")
async def resume_fleet_rollout(
    rollout_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    try:
        rollout = fleet.resume(principal.subject, rollout_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    _audit_admin(
        principal,
        tool="admin.fleet.resume",
        device_id=None,
        arguments={"rollout_id": rollout_id},
        risk="critical",
    )
    return {"rollout": rollout}


@app.post("/api/fleet-rollouts/{rollout_id}/devices/{device_id}/skip")
async def skip_fleet_device(
    rollout_id: str, device_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    rollout = db.get_fleet_rollout(principal.subject, rollout_id)
    if not rollout:
        raise HTTPException(404, "fleet rollout not found")
    member = next(
        (d for d in rollout["devices"] if str(d["device_id"]) == device_id), None
    )
    if not member:
        raise HTTPException(404, "rollout device not found")
    if str(member["state"]) in {"activating", "committed"}:
        raise HTTPException(409, "cannot skip an activating or committed device")
    db.set_fleet_device_state(
        principal.subject,
        rollout_id,
        device_id,
        "skipped",
        last_error="operator_skipped",
        event="device.skipped",
        detail={"by": principal.subject},
    )
    _audit_admin(
        principal,
        tool="admin.fleet.skip",
        device_id=device_id,
        arguments={"rollout_id": rollout_id},
        risk="high",
    )
    return {"rollout": fleet.reconcile(principal.subject, rollout_id)}


@app.delete("/api/fleet-rollouts/{rollout_id}")
async def cancel_fleet_rollout(
    rollout_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    if not db.cancel_fleet_rollout(principal.subject, rollout_id):
        raise HTTPException(404, "active fleet rollout not found")
    _audit_admin(
        principal,
        tool="admin.fleet.cancel",
        device_id=None,
        arguments={"rollout_id": rollout_id},
        risk="critical",
    )
    return {"ok": True, "rollout": db.get_fleet_rollout(principal.subject, rollout_id)}


@app.get("/api/audit")
async def api_audit(
    limit: int = 100,
    device_id: str | None = None,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    if device_id:
        _owned_device(principal, device_id)
    return {
        "events": db.recent_audit(
            principal.subject, max(1, min(limit, 500)), device_id=device_id
        )
    }


@app.get("/api/jobs")
async def api_jobs(
    active: bool = False,
    device_id: str | None = None,
    limit: int = 100,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    if device_id:
        _owned_device(principal, device_id)
    return {
        "jobs": db.list_jobs(
            principal.subject,
            active_only=active,
            device_id=device_id,
            limit=max(1, min(limit, 500)),
        )
    }


@app.post("/api/jobs/{execution_id}/cancel")
async def cancel_active_job(
    execution_id: str,
    principal: Principal = Depends(require_principal),
) -> dict[str, Any]:
    cancelled = await agents.cancel_job(principal.subject, execution_id)
    if not cancelled:
        raise HTTPException(404, "active_job_not_found")
    _audit_admin(
        principal,
        tool="panel.job.cancel",
        device_id=None,
        arguments={"execution_id": execution_id},
        risk="medium",
    )
    return {"ok": True, "execution_id": execution_id, "status": "cancelled"}


@app.get("/api/enrollment-tokens")
async def enrollment_tokens(
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    return {"tokens": db.list_enrollment_tokens(principal.subject)}


@app.post("/api/enrollment-tokens")
async def create_enrollment(
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    item = db.create_enrollment_token(
        principal.subject, settings.enrollment_ttl_seconds
    )
    _audit_admin(
        principal,
        tool="admin.enrollment.create",
        device_id=None,
        arguments={"token_id": item["id"], "expires_at": item["expires_at"]},
        risk="medium",
    )
    return {
        **item,
        "enroll_example": (
            f"commandcore-agent enroll {item['token']} --control-url {settings.public_base_url} "
            f"--agent-url {settings.agent_base_url}"
        ),
    }


@app.delete("/api/enrollment-tokens/{token_id}")
async def cancel_enrollment(
    token_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    if not db.cancel_enrollment_token(principal.subject, token_id):
        _audit_admin(
            principal,
            tool="admin.enrollment.cancel",
            device_id=None,
            arguments={"token_id": token_id},
            status="error",
            risk="medium",
        )
        raise HTTPException(404, "active enrollment token not found")
    _audit_admin(
        principal,
        tool="admin.enrollment.cancel",
        device_id=None,
        arguments={"token_id": token_id},
        risk="medium",
    )
    return {"ok": True}


@app.post("/api/agent/enroll")
async def enroll(req: EnrollmentRequest, request: Request) -> JSONResponse:
    peer = request.client.host if request.client else "unknown"
    try:
        enrollment_service.rate_limit(peer, "agent-enroll", 30)
    except ValueError:
        return JSONResponse(
            {"error": "rate_limited"},
            status_code=429,
            headers={"Retry-After": "60"},
        )
    if req.protocol_version != "1":
        return JSONResponse(
            {"error": "unsupported_agent_protocol", "supported": ["1"]}, status_code=400
        )
    owner = db.consume_enrollment_token(req.token)
    if not owner:
        return JSONResponse(
            {"error": "invalid_expired_or_used_enrollment_token"}, status_code=401
        )
    result = db.register_device(
        owner_id=owner,
        display_name=req.display_name,
        hostname=req.hostname,
        platform=req.platform,
        architecture=req.architecture,
        agent_version=req.agent_version,
        agent_protocol_version=req.protocol_version,
        public_key_b64=req.public_key_b64,
        capabilities=req.capabilities,
        auto_approve=settings.auto_approve_enrollment,
    )
    db.add_audit(
        user_id=owner,
        client_id="agent-enrollment",
        device_id=result["device_id"],
        tool="admin.device.enroll",
        args_summary=audit_summary(
            {
                "display_name": req.display_name,
                "hostname": req.hostname,
                "platform": req.platform,
                "architecture": req.architecture,
            }
        ),
        execution_id=None,
        status="ok",
        duration_ms=0,
        exit_code=None,
        risk_class="medium",
    )
    return JSONResponse(result, status_code=201)


@app.post("/api/devices/{device_id}/approve")
async def approve(
    device_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    if not db.approve_device(principal.subject, device_id):
        _audit_admin(
            principal,
            tool="admin.device.approve",
            device_id=device_id,
            arguments={},
            status="error",
            risk="high",
        )
        raise HTTPException(404, "device not found, already approved, or revoked")
    _audit_admin(
        principal,
        tool="admin.device.approve",
        device_id=device_id,
        arguments={},
        risk="high",
    )
    return {"ok": True, "device": db.get_device(device_id)}


@app.post("/api/devices/{device_id}/revoke")
async def revoke(
    device_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    if not db.revoke_device(principal.subject, device_id):
        _audit_admin(
            principal,
            tool="admin.device.revoke",
            device_id=device_id,
            arguments={},
            status="error",
            risk="critical",
        )
        raise HTTPException(404, "device not found or already revoked")
    await agents.disconnect_device(device_id, revoked=True)
    _audit_admin(
        principal,
        tool="admin.device.revoke",
        device_id=device_id,
        arguments={},
        risk="critical",
    )
    return {"ok": True}


@app.post("/api/devices/{device_id}/rotate-token")
async def rotate_token(
    device_id: str, principal: Principal = Depends(require_admin)
) -> dict[str, Any]:
    raw = db.rotate_device_token(principal.subject, device_id)
    if not raw:
        _audit_admin(
            principal,
            tool="admin.device.rotate_token",
            device_id=device_id,
            arguments={},
            status="error",
            risk="critical",
        )
        raise HTTPException(404, "device not found or revoked")
    await agents.disconnect_device(device_id)
    _audit_admin(
        principal,
        tool="admin.device.rotate_token",
        device_id=device_id,
        arguments={},
        risk="critical",
    )
    return {
        "device_id": device_id,
        "device_token": raw,
        "note": "Store this on the device with `commandcore-agent set-token` (hidden prompt) and restart the Agent. It is shown only once.",
    }


@app.post("/api/devices/{device_id}/permissions")
async def permissions(
    device_id: str,
    req: PermissionRequest,
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    before = _owned_device(principal, device_id, allow_revoked=False)[
        "permission_profile"
    ]
    try:
        ok = db.set_permission(principal.subject, device_id, req.profile)
    except ValueError as exc:
        _audit_admin(
            principal,
            tool="admin.device.permissions",
            device_id=device_id,
            arguments={"from": before, "to": req.profile},
            status="error",
            risk="high",
        )
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        _audit_admin(
            principal,
            tool="admin.device.permissions",
            device_id=device_id,
            arguments={"from": before, "to": req.profile},
            status="error",
            risk="high",
        )
        raise HTTPException(409, str(exc)) from exc
    if not ok:
        raise HTTPException(404, "device not found")
    _audit_admin(
        principal,
        tool="admin.device.permissions",
        device_id=device_id,
        arguments={"from": before, "to": req.profile},
        risk="high",
    )
    return {"ok": True, "device": db.get_device(device_id)}


@app.post("/api/devices/{device_id}/inspect")
async def inspect_device(
    device_id: str, principal: Principal = Depends(require_principal)
) -> dict[str, Any]:
    device = _accessible_device(principal, device_id, allow_revoked=False)
    if device["status"] != "online":
        raise HTTPException(409, "device_offline")
    panel_principal = principal
    try:
        info = await tools.call(
            panel_principal, "system.info", {"device_id": device_id}
        )
        usage = await tools.call(
            panel_principal, "system.metrics", {"device_id": device_id}
        )
    except ToolError as exc:
        raise HTTPException(409, exc.message) from exc
    return {
        "device_id": device_id,
        "system_info": info.get("result"),
        "system_metrics": usage.get("result"),
    }


def _browser_consent_session(request):
    # Do not fall back to a tool bearer, bootstrap credential or client hint.
    if request.headers.get("authorization"):
        return None
    cookie = request.cookies.get(settings.panel_cookie_name, "")
    claims = panel_session_claims(secret=settings.session_secret, token=cookie)
    if (
        not claims
        or claims.get("auth_kind") != "oauth2-panel"
        or not owner_allowed(settings.private_owner_subject, str(claims.get("sub", "")))
        or claims.get("exp", 0) <= time.time()
        or not scope_allows(claims.get("scopes") or (), FULL_SCOPE)
    ):
        return None
    return Principal(
        str(claims["sub"]),
        settings.panel_oauth_client_id,
        "oauth2-panel",
        tuple(claims["scopes"]),
        settings.oauth_issuer,
        int(claims["exp"]),
    ), cookie


def _browser_consent_csrf(cookie, execution_id):
    return hmac.new(
        settings.session_secret.encode(),
        ("owner-consent:" + execution_id + ":" + cookie).encode(),
        hashlib.sha256,
    ).hexdigest()


def _consent_page(execution_id, status=200, **kwargs):
    return HTMLResponse(
        review_page(execution_id, **kwargs),
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/owner-approval", include_in_schema=False)
async def owner_approval_handoff(request: Request):
    if owner_job_mcp is None:
        raise HTTPException(404, "not_found")
    if isinstance(owner_job_mcp, BrowserOwnerConsent):
        try:
            execution_id = owner_job_mcp._execution_id(dict(request.query_params))
            session = _browser_consent_session(request)
            if session is None:
                return _consent_page(execution_id)
            principal, cookie = session
            proposal, device = owner_job_mcp.review(principal, execution_id)
            return _consent_page(
                execution_id,
                proposal=proposal,
                device=device,
                csrf=_browser_consent_csrf(cookie, execution_id),
            )
        except (ValueError, TypeError, KeyError):
            return _consent_page(
                "", status=404, message="Request unavailable or expired."
            )
    return HTMLResponse(
        web_asset("owner-approval-handoff.html").read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


@app.post("/owner-approval", include_in_schema=False)
async def owner_approval_decide(request: Request):
    if not isinstance(owner_job_mcp, BrowserOwnerConsent):
        raise HTTPException(404, "not_found")
    session = _browser_consent_session(request)
    if (
        session is None
        or not request.headers.get("origin")
        or not _same_origin(request)
        or request.headers.get("content-type", "").split(";")[0]
        != "application/x-www-form-urlencoded"
    ):
        raise HTTPException(403, "authenticated same-origin owner review required")
    principal, cookie = session
    try:
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 2048:
                raise ValueError("invalid decision")
        values = parse_qs(body.decode("ascii"), strict_parsing=True, max_num_fields=3)
        if set(values) != {"execution_id", "csrf", "decision"} or any(
            len(v) != 1 for v in values.values()
        ):
            raise ValueError("invalid decision")
        execution_id = owner_job_mcp._execution_id(
            {"execution_id": values["execution_id"][0]}
        )
        if not hmac.compare_digest(
            values["csrf"][0], _browser_consent_csrf(cookie, execution_id)
        ):
            raise HTTPException(403, "invalid confirmation")
        decision = values["decision"][0]
        if decision == "deny":
            owner_job_mcp.deny(principal, execution_id)
            return _consent_page(execution_id, message="Denied. No command ran.")
        if decision != "approve":
            raise ValueError("invalid decision")
        result = await owner_job_mcp.approve(
            principal,
            execution_id,
            lambda: _browser_consent_session(request) is not None,
        )
        return _consent_page(
            execution_id,
            message=f"Execution status: {result.status}; exit code: {result.exit_code}.",
        )
    except (ValueError, TypeError, KeyError, UnicodeError):
        return _consent_page(
            "",
            status=409,
            message="Request unavailable or expired. Check status before creating another.",
        )
    except RuntimeError:
        return _consent_page(
            "",
            status=409,
            message="Execution unavailable. Check the request status before creating another.",
        )


@app.get("/owner-approval.css", include_in_schema=False)
async def owner_approval_styles():
    if owner_job_mcp is None:
        raise HTTPException(404, "not_found")
    return Response(
        web_asset("owner-approval-handoff.css").read_bytes(),
        media_type="text/css",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/owner-approval.js", include_in_schema=False)
async def owner_approval_script():
    if owner_job_mcp is None:
        raise HTTPException(404, "not_found")
    return Response(
        web_asset("owner-approval-handoff.js").read_bytes(),
        media_type="application/javascript",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/owner-jobs/relay")
async def owner_job_pilot(request: Request):
    return await handle_pilot(
        request,
        settings=settings,
        authenticate=lambda token: _authenticate_bearer(token, owner_job_route=True),
        relay=tools.relay_owner_job,
        proposals=owner_job_proposals,
    )


@app.get("/api/owner-jobs/proposals", include_in_schema=False)
@app.post("/api/owner-jobs/proposals", include_in_schema=False)
async def owner_job_propose(request: Request):
    return await handle_temporary_proposal(
        request,
        settings=settings,
        authenticate=lambda token: _authenticate_bearer(token, owner_job_route=True),
        proposals=owner_job_proposals,
    )


@app.api_route(
    "/api/owner-jobs/proposals/{execution_id}",
    methods=["GET", "DELETE"],
    include_in_schema=False,
)
async def owner_job_review_proposal(execution_id: str, request: Request):
    return await handle_temporary_proposal(
        request,
        settings=settings,
        authenticate=lambda token: _authenticate_bearer(token, owner_job_route=True),
        proposals=owner_job_proposals,
        execution_id=execution_id,
    )


@app.get("/api/owner-jobs/proposals/{execution_id}/status", include_in_schema=False)
async def owner_job_proposal_status(execution_id: str, request: Request):
    return await handle_temporary_proposal(
        request,
        settings=settings,
        authenticate=lambda token: _authenticate_bearer(token, owner_job_route=True),
        proposals=owner_job_proposals,
        execution_id=execution_id,
        requester_status=True,
    )


@app.get("/api/agent/identity-status", include_in_schema=False)
async def agent_identity_status(request: Request) -> dict[str, Any]:
    """Authenticated read-only device identity status check (never leaks arbitrary device IDs)."""
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Device ") or ":" not in auth[7:]:
        raise HTTPException(401, "unauthorized")
    device_id, raw_token = auth[7:].split(":", 1)
    row = db.get_device_auth_row(device_id)
    if not row or not hmac.compare_digest(
        token_hash(raw_token), str(row["device_token_hash"])
    ):
        raise HTTPException(401, "unauthorized")
    if row.get("revoked_at"):
        return {"status": "revoked", "device_id": device_id}
    if not row.get("approved_at"):
        return {"status": "pending", "device_id": device_id}
    return {"status": "active", "device_id": device_id}


@app.websocket("/agent")
async def agent_socket(websocket: WebSocket) -> None:
    await agents.handle_websocket(websocket)


@app.post("/mcp")
@app.post("/mcp/core")
async def mcp_endpoint(request: Request) -> JSONResponse:
    token = _bearer(request.headers.get("authorization"))
    principal = _authenticate_bearer(token, request.headers.get("x-commandcore-client"))
    if principal is None:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32001, "message": "Unauthorized"},
            },
            status_code=401,
            headers={
                "WWW-Authenticate": _www_authenticate(
                    " ".join(_public_discovery_scopes()),
                    error="invalid_token" if token is not None else None,
                    error_description=(
                        "The access token is invalid or expired"
                        if token is not None
                        else None
                    ),
                )
            },
        )
    handler = core_mcp if request.url.path == "/mcp/core" else mcp
    return await handler.handle(request, principal)


@app.get("/api/devices/{device_id}/activity")
async def device_activity(
    device_id: str,
    details: bool = False,
    principal: Principal = Depends(require_principal),
):
    _accessible_device(principal, device_id, allow_revoked=False)
    if not scope_allows(
        principal.scopes, "commandcore:read"
    ) and principal.auth_kind not in {"bootstrap-bearer", "panel-cookie"}:
        raise HTTPException(403, "read scope required")
    if details:
        _require_activity_details(principal)
        return _account_activity_response(principal, device_id=device_id, details=True)
    return JSONResponse(
        {"events": db.list_activity(device_id, owner_id=principal.subject)},
        headers={"Cache-Control": "no-store", "Vary": "Cookie, Authorization"},
    )


@app.get("/api/activity")
async def account_activity(
    details: bool = False, principal: Principal = Depends(require_principal)
):
    if not scope_allows(
        principal.scopes, "commandcore:read"
    ) and principal.auth_kind not in {"bootstrap-bearer", "panel-cookie"}:
        raise HTTPException(403, "read scope required")
    if details:
        _require_activity_details(principal)
    return _account_activity_response(principal, details=details)


def _require_activity_details(principal: Principal) -> None:
    if not (
        principal.auth_kind == "oauth2-panel"
        and principal.issuer
        and scope_allows(principal.scopes, "commandcore:standard")
    ):
        raise HTTPException(
            403, "Activity details require verified STANDARD panel identity"
        )


def _account_activity_response(
    principal: Principal, *, device_id: str | None = None, details: bool = False
):
    devices = [
        d
        for d in db.list_accessible_devices(principal.subject)
        if not d.get("revoked_at") and (device_id is None or d["id"] == device_id)
    ]
    feed = tools.live_activity.snapshot(
        principal,
        db.recent_audit(principal.subject, limit=100),
        devices,
        50,
        stable_summary=True,
        panel_details=details,
        device_filter=device_id,
    )
    durable = {}
    for device in devices:
        for event in db.list_activity(
            device["id"], limit=50, owner_id=principal.subject
        ):
            durable[event["execution_id"]] = event
    for row in feed["events"]:
        event = durable.pop(row.get("execution_id"), None)
        if event is None:
            for execution_id, candidate in list(durable.items()):
                if candidate.get("source", {}).get("operation_id") == row["id"]:
                    event = durable.pop(execution_id)
                    break
        if event is not None:
            # Keep the live operation key stable through completion.
            row.update(
                {k: v for k, v in event.items() if k not in {"id", "started_at"}}
            )
    for event in durable.values():
        event = dict(event)
        event["id"] = event["execution_id"]
        feed["events"].append(event)
    from datetime import datetime

    def epoch(row):
        value = row.get("started_at")
        if isinstance(value, (float, int)):
            return value
        try:
            return datetime.fromisoformat(str(value)).timestamp()
        except (ValueError, TypeError):
            return 0

    feed["events"].sort(key=epoch, reverse=True)
    feed["events"] = feed["events"][:100]
    return JSONResponse(
        feed, headers={"Cache-Control": "no-store", "Vary": "Cookie, Authorization"}
    )


@app.post("/recovery/mcp", include_in_schema=False)
async def recovery_mcp(request: Request):
    import ipaddress

    try:
        local = bool(
            request.client and ipaddress.ip_address(request.client.host).is_loopback
        )
    except ValueError:
        local = False
    token = _bearer(request.headers.get("authorization"))
    forwarded = any(
        request.headers.get(h)
        for h in ("forwarded", "x-forwarded-for", "cf-connecting-ip")
    )
    if (
        not settings.recovery_enabled
        or not local
        or forwarded
        or not token
        or not constant_time_token_equal(token, settings.api_token)
    ):
        raise HTTPException(401, "recovery authentication denied")
    principal = Principal(
        settings.bootstrap_subject, "local-recovery", "bootstrap-bearer", ALL_SCOPES
    )
    return await mcp.handle(request, principal)


@app.get("/mcp")
@app.delete("/mcp")
@app.get("/mcp/core")
@app.delete("/mcp/core")
async def mcp_non_post() -> JSONResponse:
    return JSONResponse(
        {
            "error": "MCP 2026 Streamable HTTP uses POST; GET/DELETE are not implemented."
        },
        status_code=405,
    )


def run() -> None:
    uvicorn.run(
        "commandcore_server.main:app",
        host=settings.host,
        port=settings.port,
        reload=False,
        access_log=False,
        proxy_headers=False,
        timeout_graceful_shutdown=max(1, settings.graceful_shutdown_timeout_seconds),
    )


if __name__ == "__main__":
    run()
