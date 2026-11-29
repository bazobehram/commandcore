"""JWKS must remain verifiable when Cloudflare rejects Python-urllib."""

from unittest.mock import patch

from commandcore_server.auth import OAuthSettings, OAuthVerifier


def test_jwks_client_user_agent_preserves_identity_trust_constraints():
    settings = OAuthSettings(
        issuer="https://commandcore.app/identity/api",
        audience="https://commandcore.app/mcp",
        jwks_url="https://commandcore.app/identity/api/jwks",
    )
    with patch("commandcore_server.auth.PyJWKClient") as client:
        verifier = OAuthVerifier(settings)
    assert verifier.settings.issuer == "https://commandcore.app/identity/api"
    assert verifier.settings.audience == "https://commandcore.app/mcp"
    assert verifier.settings.algorithms == ("RS256", "ES256", "EdDSA")
    client.assert_called_once_with(
        "https://commandcore.app/identity/api/jwks",
        cache_keys=True,
        lifespan=300,
        headers={"User-Agent": "CommandCore OAuth Resource Server/1.0"},
    )
