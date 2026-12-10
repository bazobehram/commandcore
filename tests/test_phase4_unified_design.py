"""Phase 4 unified visual identity tests across landing, Workspace, Identity, Enroll, and Docs."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_all_five_surfaces_share_light_workspace_palette_and_dark_theme_toggle() -> (
    None
):
    landing_html = (ROOT / "deploy/public/site/index.html").read_text(encoding="utf-8")
    landing_css = (ROOT / "deploy/public/site/site/landing.css").read_text(
        encoding="utf-8"
    )
    theme_js = (ROOT / "deploy/public/site/site/theme.js").read_text(encoding="utf-8")
    identity_css = (ROOT / "apps/identity/ui/style.css").read_text(encoding="utf-8")
    enroll_css = (ROOT / "apps/web/onboarding.css").read_text(encoding="utf-8")
    enroll_html = (ROOT / "apps/web/onboarding.html").read_text(encoding="utf-8")
    workspace_scss = (ROOT / "apps/workspace-angular/src/styles.scss").read_text(
        encoding="utf-8"
    )
    docs_builder = (ROOT / "scripts/build_public_site.py").read_text(encoding="utf-8")

    # Shared theme key across all surfaces
    assert "cc-theme" in theme_js
    assert 'id="theme-toggle"' in landing_html
    assert 'html[data-theme="dark"]' in landing_css
    assert 'html[data-theme="dark"]' in identity_css
    assert 'html[data-theme="dark"]' in enroll_css
    assert 'html[data-theme="dark"]' in workspace_scss
    assert "html[data-theme='dark']" in docs_builder

    # Identity UI must default to light Workspace palette, not dark navy/turquoise
    assert "--bg:#f6f8fd" in identity_css
    assert "#43dfcd" not in identity_css
    assert "#090f18" not in identity_css

    # Enrollment approval UI must default to light Workspace palette, not dark #0a0d10
    assert "--bg:#f6f8fd" in enroll_css
    assert "#0a0d10" not in enroll_css
    assert "/workspace/" in enroll_html

    # Hosted docs must default to light Workspace palette, not dark navy #0b1420 / #55e4cb
    assert "#f6f8fd" in docs_builder
    assert "#0b1420" not in docs_builder
    assert "#55e4cb" not in docs_builder

    # Landing page communicates Windows + Linux, self-hosting, AI clients, and legal links
    for token in (
        "Windows",
        "Linux",
        "Self-host",
        "/docs/SELF_HOSTING.html",
        "/privacy",
        "/terms",
    ):
        assert token in landing_html

    assert (
        ".primary-button svg" in identity_css
        and "width:18px;height:18px" in identity_css
    )
