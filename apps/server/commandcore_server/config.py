from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def panel_oauth_endpoints(settings) -> tuple[str, str]:
    """Explicit, operator-selected endpoints; legacy issuer paths are unchanged.

    Overrides must be a complete HTTPS pair on the configured issuer origin.
    Never let a callback, browser query or discovery redirect select the token
    destination (which receives the authorization code and PKCE verifier).
    """
    authorize = getattr(settings, "panel_oauth_authorization_url", "")
    token = getattr(settings, "panel_oauth_token_url", "")
    if not authorize and not token:
        issuer = settings.oauth_issuer.rstrip("/")
        return issuer + "/authorize", issuer + "/oauth/token"
    if not authorize or not token:
        raise ValueError("configure both PANEL_OAUTH endpoint URLs or neither")

    def origin(value: str) -> tuple[str, str, int]:
        if any(c.isspace() or ord(c) < 32 or c == chr(92) for c in value):
            raise ValueError("invalid PANEL_OAUTH endpoint URL")
        url = urlsplit(value)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or "?" in value
            or "#" in value
        ):
            raise ValueError("PANEL_OAUTH endpoints require clean HTTPS URLs")
        return url.scheme, url.hostname, url.port or 443

    issuer_origin = origin(settings.oauth_issuer)
    if any(origin(value) != issuer_origin for value in (authorize, token)):
        raise ValueError("PANEL_OAUTH endpoints must share the issuer origin")
    if authorize == token:
        raise ValueError("PANEL_OAUTH endpoints must be distinct")
    return authorize, token


@dataclass(frozen=True)
class Settings:
    host: str = os.getenv("COMMANDCORE_HOST", "0.0.0.0")
    port: int = int(os.getenv("COMMANDCORE_PORT", "8787"))
    db_path: str = os.getenv("COMMANDCORE_DB", "./commandcore.sqlite3")
    api_token: str = os.getenv("COMMANDCORE_API_TOKEN", "")
    public_bootstrap_enabled: bool = _bool(
        "COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED", False
    )
    recovery_enabled: bool = _bool("COMMANDCORE_RECOVERY_ENABLED", False)
    panel_session_secret: str = os.getenv("COMMANDCORE_PANEL_SESSION_SECRET", "")
    oauth_algorithms: tuple[str, ...] = tuple(
        x.strip()
        for x in os.getenv("COMMANDCORE_OAUTH_ALGORITHMS", "RS256,ES256,EdDSA").split(
            ","
        )
        if x.strip()
    )
    bootstrap_subject: str = os.getenv(
        "COMMANDCORE_BOOTSTRAP_SUBJECT", "bootstrap-admin"
    )
    # Optional private-only owner boundary; never enable on public/multi-user hosts.
    # Supply an exact verified OAuth subject through deployment configuration.
    private_owner_subject: str = os.getenv(
        "COMMANDCORE_PRIVATE_OWNER_SUBJECT", ""
    ).strip()
    public_base_url: str = os.getenv(
        "COMMANDCORE_PUBLIC_BASE_URL", "http://127.0.0.1:8787"
    )
    mcp_base_url: str = os.getenv(
        "COMMANDCORE_MCP_BASE_URL", "http://127.0.0.1:8787/mcp"
    )
    agent_base_url: str = os.getenv(
        "COMMANDCORE_AGENT_BASE_URL", "ws://127.0.0.1:8787/agent"
    )
    enrollment_ttl_seconds: int = int(
        os.getenv("COMMANDCORE_ENROLLMENT_TTL_SECONDS", "600")
    )
    selection_ttl_seconds: int = int(
        os.getenv("COMMANDCORE_SELECTION_TTL_SECONDS", "86400")
    )
    heartbeat_timeout_seconds: int = int(
        os.getenv("COMMANDCORE_HEARTBEAT_TIMEOUT_SECONDS", "45")
    )
    graceful_shutdown_timeout_seconds: int = int(
        os.getenv("COMMANDCORE_GRACEFUL_SHUTDOWN_SECONDS", "8")
    )
    max_job_output_bytes: int = int(
        os.getenv("COMMANDCORE_MAX_JOB_OUTPUT_BYTES", "1048576")
    )
    max_transfer_bytes: int = int(
        os.getenv("COMMANDCORE_MAX_TRANSFER_BYTES", "10485760")
    )
    auto_approve_enrollment: bool = _bool("COMMANDCORE_AUTO_APPROVE_ENROLLMENT", False)
    panel_session_ttl_seconds: int = int(
        os.getenv("COMMANDCORE_PANEL_SESSION_TTL_SECONDS", "28800")
    )
    panel_cookie_name: str = os.getenv(
        "COMMANDCORE_PANEL_COOKIE_NAME", "commandcore_session"
    )
    panel_cookie_secure: bool = _bool(
        "COMMANDCORE_PANEL_COOKIE_SECURE",
        os.getenv("COMMANDCORE_PUBLIC_BASE_URL", "http://127.0.0.1:8787").startswith(
            "https://"
        ),
    )
    oauth_enabled: bool = _bool("COMMANDCORE_OAUTH_ENABLED", False)
    panel_oauth_client_id: str = os.getenv(
        "COMMANDCORE_PANEL_OAUTH_CLIENT_ID", ""
    ).strip()
    oauth_issuer: str = os.getenv("COMMANDCORE_OAUTH_ISSUER", "").strip()
    panel_oauth_authorization_url: str = os.getenv(
        "COMMANDCORE_PANEL_OAUTH_AUTHORIZATION_URL", ""
    ).strip()
    panel_oauth_token_url: str = os.getenv(
        "COMMANDCORE_PANEL_OAUTH_TOKEN_URL", ""
    ).strip()
    oauth_audience: str = os.getenv("COMMANDCORE_OAUTH_AUDIENCE", "").strip()
    # Provider request syntax only; JWT audience verification is unchanged.
    panel_oauth_target_parameter: str = os.getenv(
        "COMMANDCORE_PANEL_OAUTH_TARGET_PARAMETER", "audience"
    ).strip()
    oauth_jwks_url: str = os.getenv("COMMANDCORE_OAUTH_JWKS_URL", "").strip()
    oauth_authorization_servers: tuple[str, ...] = tuple(
        x.strip()
        for x in os.getenv("COMMANDCORE_OAUTH_AUTHORIZATION_SERVERS", "").split(",")
        if x.strip()
    )
    # Discovery metadata only: absence preserves historical scope advertisement.
    # This never changes JWT validation, management rights or device grants.
    oauth_discovery_scopes: tuple[str, ...] | None = (
        tuple(
            x.strip()
            for x in os.environ["COMMANDCORE_OAUTH_DISCOVERY_SCOPES"].split(",")
        )
        if "COMMANDCORE_OAUTH_DISCOVERY_SCOPES" in os.environ
        else None
    )
    recommended_agent_version: str = os.getenv(
        "COMMANDCORE_RECOMMENDED_AGENT_VERSION", "0.9.8"
    )
    agent_update_manifest_url: str = os.getenv(
        "COMMANDCORE_AGENT_UPDATE_MANIFEST_URL", ""
    ).strip()

    owner_account_consent_enabled: bool = _bool(
        "COMMANDCORE_OWNER_ACCOUNT_CONSENT_ENABLED", False
    )
    owner_account_consent_pilot_subject: str = os.getenv(
        "COMMANDCORE_OWNER_ACCOUNT_CONSENT_PILOT_SUBJECT", ""
    )
    owner_account_consent_pilot_device_id: str = os.getenv(
        "COMMANDCORE_OWNER_ACCOUNT_CONSENT_PILOT_DEVICE_ID", ""
    )
    owner_job_pilot_enabled: bool = _bool("COMMANDCORE_OWNER_JOB_PILOT_ENABLED", False)
    owner_job_temporary_pilot_enabled: bool = _bool(
        "COMMANDCORE_OWNER_JOB_TEMPORARY_PILOT_ENABLED", False
    )
    owner_job_queue_db_path: str = os.getenv("COMMANDCORE_OWNER_JOB_QUEUE_DB", "")
    owner_job_queue_key_file: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_QUEUE_KEY_FILE", ""
    )
    owner_job_temporary_requester_client_id: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_TEMPORARY_REQUESTER_CLIENT_ID", ""
    )
    owner_job_pilot_device_id: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_PILOT_DEVICE_ID", ""
    )
    owner_job_pilot_subject: str = os.getenv("COMMANDCORE_OWNER_JOB_PILOT_SUBJECT", "")
    owner_job_pilot_client_id: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_PILOT_CLIENT_ID", ""
    )

    def validate(self) -> None:
        subject = self.owner_account_consent_pilot_subject
        device = self.owner_account_consent_pilot_device_id
        if bool(subject) != bool(device):
            raise RuntimeError(
                "owner account consent pilot requires both subject and device ID"
            )
        if subject:
            try:
                if (
                    not 1 <= len(subject) <= 256
                    or any(c.isspace() or ord(c) < 32 for c in subject)
                    or str(UUID(device)) != device
                ):
                    raise ValueError("invalid pilot scope")
            except ValueError as exc:
                raise RuntimeError("invalid owner account consent pilot scope") from exc
        try:
            panel_oauth_endpoints(self)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        if self.panel_oauth_target_parameter not in {"audience", "resource"}:
            raise RuntimeError(
                "COMMANDCORE_PANEL_OAUTH_TARGET_PARAMETER must be audience or resource"
            )
        if self.private_owner_subject:
            if not self.oauth_enabled or self.public_bootstrap_enabled:
                raise RuntimeError(
                    "private owner restriction requires OAuth and disabled public bootstrap"
                )
            if (
                any(c.isspace() for c in self.private_owner_subject)
                or self.private_owner_subject == "*"
            ):
                raise RuntimeError(
                    "private owner subject must be a single exact OAuth subject"
                )
        if len(self.api_token) < 32:
            raise RuntimeError(
                "COMMANDCORE_API_TOKEN is required and must be at least 32 characters"
            )
        if self.panel_session_secret and len(self.panel_session_secret) < 32:
            raise RuntimeError(
                "Panel signing secret must contain at least 32 characters"
            )
        if self.panel_session_secret and self.panel_session_secret == self.api_token:
            raise RuntimeError(
                "Panel signing secret must differ from the bootstrap token"
            )
        if not self.public_bootstrap_enabled and not self.panel_session_secret:
            raise RuntimeError(
                "Hardened authentication requires a separate panel signing secret"
            )
        if not self.oauth_algorithms or any(
            a not in {"RS256", "ES256", "EdDSA"} for a in self.oauth_algorithms
        ):
            raise RuntimeError("Invalid OAuth asymmetric algorithm allowlist")

        if self.panel_session_ttl_seconds < 300:
            raise RuntimeError(
                "COMMANDCORE_PANEL_SESSION_TTL_SECONDS must be at least 300"
            )
        if self.oauth_discovery_scopes is not None:
            from .auth import ALL_SCOPES

            scopes = self.oauth_discovery_scopes
            if (
                not scopes
                or len(scopes) != len(set(scopes))
                or any(scope not in ALL_SCOPES for scope in scopes)
            ):
                raise RuntimeError(
                    "COMMANDCORE_OAUTH_DISCOVERY_SCOPES must be a nonempty, "
                    "unique subset of known scopes"
                )

        if self.oauth_enabled:
            missing = [
                name
                for name, value in {
                    "COMMANDCORE_OAUTH_ISSUER": self.oauth_issuer,
                    "COMMANDCORE_OAUTH_AUDIENCE": self.oauth_audience,
                    "COMMANDCORE_OAUTH_JWKS_URL": self.oauth_jwks_url,
                }.items()
                if not value
            ]
            if missing:
                raise RuntimeError("OAuth enabled but missing: " + ", ".join(missing))

    @property
    def session_secret(self) -> str:
        return self.panel_session_secret or self.api_token
