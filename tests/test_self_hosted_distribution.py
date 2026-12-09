"""Targeted Phase 5 verification for Open Source & Self-hosted distribution defaults."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_docker_compose_enforces_secure_loopback_and_privilege_defaults():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:8787:8787"' in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose
    assert "- ALL" in compose
    assert "/healthz" in compose


def test_env_example_has_fail_closed_defaults_and_distribution_option():
    env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
    values = {}
    for line in env_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()

    assert values["COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED"] == "false"
    assert values["COMMANDCORE_RECOVERY_ENABLED"] == "false"
    assert values["COMMANDCORE_AUTO_APPROVE_ENROLLMENT"] == "false"
    assert values["COMMANDCORE_PANEL_COOKIE_SECURE"] == "true"
    assert values["COMMANDCORE_OAUTH_ENABLED"] == "false"
    assert values["COMMANDCORE_AGENT_MAX_PERMISSION_PROFILE"] == "STANDARD"
    assert values["COMMANDCORE_API_TOKEN"] == ""
    assert values["COMMANDCORE_PANEL_SESSION_SECRET"] == ""
    assert "COMMANDCORE_DISTRIBUTION_DIR" in values
    assert values["COMMANDCORE_PUBLIC_BASE_URL"] == "https://commandcore.example.com"


def test_self_hosting_templates_and_docs_are_complete_and_provider_neutral():
    caddy_compose = (ROOT / "docs/self-hosting/docker-compose.caddy.yml").read_text(
        encoding="utf-8"
    )
    caddyfile = (ROOT / "docs/self-hosting/Caddyfile.example").read_text(
        encoding="utf-8"
    )
    nginx_conf = (ROOT / "docs/self-hosting/nginx.conf.example").read_text(
        encoding="utf-8"
    )
    guide = (ROOT / "docs/SELF_HOSTING.md").read_text(encoding="utf-8")

    assert "no-new-privileges:true" in caddy_compose
    assert "reverse_proxy commandcore:8787" in caddyfile
    assert "Strict-Transport-Security" in caddyfile
    assert "location /agent" in nginx_conf and "location /mcp" in nginx_conf
    assert "proxy_buffering off;" in nginx_conf

    for section in (
        "Resource Requirements",
        "Quickstart with Docker Compose",
        "Authentication & MCP Integration",
        "Self-Hosted Signed Agent Distribution",
        "Online Backup",
        "Verified Restore",
        "Updating & Rolling Back",
        "Uninstalling",
    ):
        assert section in guide, f"Missing section in docs/SELF_HOSTING.md: {section}"
