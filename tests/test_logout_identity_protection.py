"""Session logout contract: Better Auth needs explicit IdP revocation."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_panel_and_identity_logout_contract():
    server = (ROOT / "apps/server/commandcore_server/main.py").read_text()
    frontend = (ROOT / "apps/workspace-angular/src/app/app.ts").read_text()
    login = (ROOT / "apps/identity/ui/login.js").read_text()
    assert '"identity_signout_required"' in server
    assert 'settings.oauth_issuer.rstrip("/")' in server
    assert "fetch('/identity/api/sign-out'" in frontend
    assert frontend.index("fetch('/identity/api/sign-out'") < frontend.index(
        "await request('/api/session','DELETE');this.endSession()"
    )
    assert "prompt: 'select_account'" in login
