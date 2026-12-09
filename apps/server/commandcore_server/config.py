from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit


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
        "COMMANDCORE_RECOMMENDED_AGENT_VERSION", "0.9.0-rc10"
    )
    agent_update_manifest_url: str = os.getenv(
        "COMMANDCORE_AGENT_UPDATE_MANIFEST_URL", ""
    ).strip()

    owner_job_pilot_enabled: bool = _bool("COMMANDCORE_OWNER_JOB_PILOT_ENABLED", False)
    owner_job_pilot_device_id: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_PILOT_DEVICE_ID", ""
    )
    owner_job_pilot_subject: str = os.getenv("COMMANDCORE_OWNER_JOB_PILOT_SUBJECT", "")
    owner_job_pilot_client_id: str = os.getenv(
        "COMMANDCORE_OWNER_JOB_PILOT_CLIENT_ID", ""
    )

    browser_enabled: bool = _bool("COMMANDCORE_BROWSER_ENABLED", False)
    browser_steel_url: str = os.getenv(
        "COMMANDCORE_BROWSER_STEEL_URL", "http://steel:3000"
    ).strip()
    browser_cdp_url: str = os.getenv(
        "COMMANDCORE_BROWSER_CDP_URL", "ws://steel:3000"
    ).strip()
    browser_egress_proxy_url: str = os.getenv(
        "COMMANDCORE_BROWSER_EGRESS_PROXY_URL", "http://browser-boundary:8080"
    ).strip()
    browser_attestation_path: str = os.getenv(
        "COMMANDCORE_BROWSER_ATTESTATION_PATH", ""
    ).strip()
    browser_attestation_key: str = os.getenv("COMMANDCORE_BROWSER_ATTESTATION_KEY", "")
    # Production option: verification-only Ed25519 public key. The signing
    # seed must stay in the separate Docker-privileged operator service.
    browser_attestation_public_key: str = os.getenv(
        "COMMANDCORE_BROWSER_ATTESTATION_PUBLIC_KEY", ""
    ).strip()
    browser_worker_manifest: str = os.getenv(
        "COMMANDCORE_BROWSER_WORKER_MANIFEST", ""
    ).strip()
    browser_dynamic_workers_enabled: bool = _bool(
        "COMMANDCORE_BROWSER_DYNAMIC_WORKERS_ENABLED", False
    )
    browser_uds_relay_enabled: bool = _bool(
        "COMMANDCORE_BROWSER_UDS_RELAY_ENABLED", False
    )
    browser_uds_relay_root: str = os.getenv(
        "COMMANDCORE_BROWSER_UDS_RELAY_ROOT", ""
    ).strip()
    browser_uds_relay_operator_uid: int = int(
        os.getenv("COMMANDCORE_BROWSER_UDS_RELAY_OPERATOR_UID", "-1")
    )
    browser_uds_relay_operator_gid: int = int(
        os.getenv("COMMANDCORE_BROWSER_UDS_RELAY_OPERATOR_GID", "-1")
    )
    browser_publication_gid: int = int(
        os.getenv("COMMANDCORE_BROWSER_PUBLICATION_GID", "-1")
    )
    browser_provision_api_enabled: bool = _bool(
        "COMMANDCORE_BROWSER_PROVISION_API_ENABLED", False
    )
    browser_provision_socket: str = os.getenv(
        "COMMANDCORE_BROWSER_PROVISION_SOCKET", ""
    ).strip()
    browser_provision_key_file: str = os.getenv(
        "COMMANDCORE_BROWSER_PROVISION_KEY_FILE", ""
    ).strip()
    browser_provision_operator_uid: int = int(
        os.getenv("COMMANDCORE_BROWSER_PROVISION_OPERATOR_UID", "-1")
    )
    browser_provision_operator_gid: int = int(
        os.getenv("COMMANDCORE_BROWSER_PROVISION_OPERATOR_GID", "-1")
    )
    browser_worker_binding_path: str = os.getenv(
        "COMMANDCORE_BROWSER_WORKER_BINDING_PATH", ""
    ).strip()
    browser_worker_id: str = os.getenv("COMMANDCORE_BROWSER_WORKER_ID", "").strip()
    browser_worker_binding_key: str = os.getenv(
        "COMMANDCORE_BROWSER_WORKER_BINDING_KEY", ""
    )
    browser_allow_hosts: tuple[str, ...] = tuple(
        host.strip().lower()
        for host in os.getenv("COMMANDCORE_BROWSER_ALLOW_HOSTS", "").split(",")
        if host.strip()
    )

    def validate(self) -> None:
        try:
            panel_oauth_endpoints(self)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        if self.panel_oauth_target_parameter not in {"audience", "resource"}:
            raise RuntimeError(
                "COMMANDCORE_PANEL_OAUTH_TARGET_PARAMETER must be audience or resource"
            )
        if (
            self.browser_enabled
            and self.browser_uds_relay_enabled
            and not (
                self.oauth_enabled
                and self.browser_dynamic_workers_enabled
                and self.browser_uds_relay_root.startswith("/")
                and self.browser_uds_relay_operator_uid > 0
                and self.browser_uds_relay_operator_gid > 0
                and self.browser_publication_gid > 0
                and self.browser_publication_gid != self.browser_uds_relay_operator_gid
                and self.browser_attestation_public_key
            )
        ):
            raise RuntimeError(
                "public Browser Unix relay requires explicit OAuth, dynamic owner pool and signed proof"
            )
        if (
            self.browser_enabled
            and self.browser_provision_api_enabled
            and not (
                self.browser_dynamic_workers_enabled
                and self.oauth_enabled
                and self.browser_provision_socket.startswith("/")
                and self.browser_provision_key_file.startswith("/")
                and self.browser_provision_operator_uid > 0
                and self.browser_provision_operator_gid > 0
            )
        ):
            raise RuntimeError(
                "OAuth Browser provisioning API requires the complete reviewed operator configuration"
            )
        if (
            self.browser_enabled
            and self.browser_dynamic_workers_enabled
            and not (
                self.oauth_enabled
                and self.browser_worker_manifest
                and self.browser_attestation_public_key
            )
        ):
            raise RuntimeError(
                "dynamic Browser requires explicit OAuth, manifest and Ed25519 public proof"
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
        if self.browser_enabled and self.oauth_enabled:
            if (
                not self.browser_worker_manifest
                or not self.browser_attestation_path
                or not (
                    self.browser_attestation_public_key
                    or len(self.browser_attestation_key) >= 32
                )
            ):
                raise RuntimeError(
                    "OAuth Browser requires a pre-provisioned multi-worker"
                    " manifest and short-lived physical attestation"
                )
            if self.browser_attestation_public_key and self.browser_attestation_key:
                raise RuntimeError(
                    "Choose Ed25519 PUBLIC verification OR legacy HMAC key"
                )
            if self.browser_attestation_public_key:
                from .browser_worker_attestation_ed25519 import _decode_key

                _decode_key(self.browser_attestation_public_key)
            if len(self.browser_worker_binding_key) < 32 or (
                not self.browser_worker_manifest
                and (not self.browser_worker_binding_path or not self.browser_worker_id)
            ):
                raise RuntimeError(
                    "OAuth Browser requires a pre-provisioned persistent worker"
                    " manifest or binding path, stable worker ID and binding key"
                )
            if self.browser_worker_manifest and (
                self.browser_worker_binding_path or self.browser_worker_id
            ):
                raise RuntimeError(
                    "Use worker manifest OR single worker settings, not both"
                )
        if self.browser_enabled and not self.browser_allow_hosts:
            raise RuntimeError(
                "Browser enabled but COMMANDCORE_BROWSER_ALLOW_HOSTS is empty"
            )
        if self.browser_enabled and (
            not self.browser_steel_url.startswith("http://")
            or not self.browser_cdp_url.startswith("ws://")
            or not self.browser_egress_proxy_url.startswith("http://")
        ):
            raise RuntimeError("Browser backend and egress proxy must use private URLs")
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
