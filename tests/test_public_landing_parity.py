"""Keep the public release homepage consistent with the private CommandCore design."""

from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "deploy/public/site"


class PageRefs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []

    def handle_starttag(self, tag, attrs):
        for field, value in attrs:
            if field in ("src", "href") and value:
                self.refs.append(value)


def test_public_home_is_the_approved_workspace_landing():
    html = (SITE / "index.html").read_text(encoding="utf-8")
    refs = PageRefs()
    refs.feed(html)
    assert "Your AI." in html
    assert "One quiet workspace" in html
    assert "Real work, one surface" in html
    assert "/site/landing.css?v=unified-20261220" in refs.refs
    assert "/site/landing.js?v=unified-20261219" in refs.refs
    assert "/auth/login" in refs.refs
    assert "/workspace/" in refs.refs
    assert "/favicon.ico?v=clean-teal-v2" in refs.refs
    assert refs.refs.count("/brand/commandcore-mark.png?v=clean-teal-v2") == 1
    assert refs.refs.count("/brand/commandcore-mark-light.png?v=cc-logo-v4") == 4
    assert refs.refs.count("/brand/commandcore-mark-dark.png?v=cc-logo-v4") == 4
    for label in (
        "Linux",
        "Windows",
        "macOS",
        "Docker / NAS / Pi",
        "Android",
        "iOS / iPadOS",
        "Cursor",
        "VS Code",
        "Claude",
        "ChatGPT",
        "Gemini",
        "Codex",
    ):
        assert label in html
    assert 'href="/app/"' not in html
    assert "your server" in html and "AI workstation" in html
    assert (SITE / "site/landing.css").stat().st_size > 1000
    assert (SITE / "site/landing.js").stat().st_size > 100


def test_one_workspace_in_build_and_redirect():
    builder = (ROOT / "scripts/build_public_site.py").read_text()
    nginx = (ROOT / "deploy/public/nginx-public.conf").read_text()
    assert 'shutil.copytree(ANGULAR, OUT / "workspace")' in builder
    assert 'href="/workspace/"' in builder
    assert "location = /workspace/" in nginx
    assert "location = /app/" in nginx
    assert "return 302 https://commandcore.app/workspace/;" in nginx
    assert "location = /auth/callback" in nginx
    assert "/app/index.html =404" not in nginx


def test_public_https_oauth_callback_and_workspace_redirects_never_expose_internal_ports():
    nginx = (ROOT / "deploy/public/nginx-public.conf").read_text()
    assert "port_in_redirect off;" in nginx
    assert "absolute_redirect off;" in nginx
    assert "proxy_redirect ~^/$ https://commandcore.app/workspace/;" in nginx
    assert "return 302 https://commandcore.app/workspace/;" in nginx
    assert "location = /auth/callback" in nginx
    assert "proxy_redirect ~^/$ /workspace/;" not in nginx
    assert "return 302 /workspace/;" not in nginx


def test_public_chatgpt_listing_links_are_consistent():
    listing = (
        "https://chatgpt.com/plugins/plugin_asdk_app_6b26c215fe888191baf350abd12fc917"
    )
    html = (SITE / "index.html").read_text(encoding="utf-8")
    refs = PageRefs()
    refs.feed(html)
    assert refs.refs.count(listing) == 2
    assert html.count("Install in ChatGPT") == 2
    assert "/docs/clients/CHATGPT.html" in refs.refs
    assert "Store in review" not in html
    for path in ("README.md", "docs/README.md", "docs/clients/CHATGPT.md"):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert listing in text
        assert "In Review" not in text
