"""Locate reviewed web assets in source checkouts and installed wheels."""

import hashlib
import sys
from pathlib import Path


def web_asset(name: str) -> Path:
    if name not in {
        "index.html",
        "onboarding.html",
        "legacy-admin.html",
        "legacy-admin.css",
        "legacy-admin.js",
        "onboarding.css",
        "onboarding.js",
        "panel.css",
        "panel.js",
        "operation-receipt.html",
        "owner-approval-card.html",
        "owner-approval-handoff.html",
        "owner-approval-handoff.css",
        "owner-approval-handoff.js",
        "operation-receipt-v1.html",
        "operation-receipt-v2.html",
        "live-execution-v01.html",
        "live-execution-v02.html",
        "activity-widget.html",
        "commandcore-widget.html",
        "shell-compact-v25.html",
        "shell-compact-v26.html",
        "shell-compact-v27.html",
        "commandcore-logo.webp",
        "commandcore-icon.png",
        "commandcore-mcp-icon.png",
        "commandcore-mark-light.png",
        "commandcore-mark-dark.png",
        "commandcore-octopus.svg",
        "commandcore-mark.svg",
        "commandcore-wordmark.png",
    }:
        raise ValueError("unknown web asset")
    # Historical resource URIs share the reviewed unified widget.
    if name == "activity-widget.html":
        name = "commandcore-widget.html"
    source = Path(__file__).resolve().parents[2] / "web" / name
    return (
        source
        if source.is_file()
        else Path(sys.prefix) / "share/commandcore/web" / name
    )


def web_page(path: Path) -> str:
    """Give reviewed static dependencies a content identity across releases."""
    html = path.read_text(encoding="utf-8")
    for name in (
        "panel.css",
        "panel.js",
        "commandcore-logo.webp",
        "commandcore-icon.png",
        "commandcore-mcp-icon.png",
        "commandcore-mark-light.png",
        "commandcore-mark-dark.png",
        "commandcore-octopus.svg",
        "commandcore-mark.svg",
        "commandcore-wordmark.png",
        "onboarding.css",
        "onboarding.js",
        "legacy-admin.css",
        "legacy-admin.js",
    ):
        reference = f'="/{name}"'
        if reference in html:
            digest = hashlib.sha256(web_asset(name).read_bytes()).hexdigest()[:16]
            html = html.replace(reference, f'="/{name}?v={digest}"')
    return html
