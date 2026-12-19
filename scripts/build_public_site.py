#!/usr/bin/env python3
"""Build static CommandCore product website, Angular workspace and hosted docs."""

import html
import re
import shutil
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parent.parent
ANGULAR = ROOT / "apps/workspace-angular/dist/commandcore-workspace/browser"
SITE = ROOT / "deploy/public/site"
DOCS = ROOT / "docs"
OUT = ROOT / "dist/public-site"

if not (ANGULAR / "index.html").is_file():
    raise SystemExit(
        "Angular bundle missing; run npm ci && npm run build in apps/workspace-angular"
    )
if OUT.exists():
    shutil.rmtree(OUT)
shutil.copytree(SITE, OUT)
shutil.copytree(ANGULAR, OUT / "app")
shutil.copytree(ANGULAR, OUT / "workspace")
# Angular's current base href may be '/' in some builds; retain same-origin root assets.
for item in ANGULAR.iterdir():
    if item.is_dir():
        if item.name == "brand":
            shutil.copytree(item, OUT / "brand", dirs_exist_ok=True)
        continue
    if item.name != "index.html" and not item.name.startswith("."):
        shutil.copy2(item, OUT / item.name)

style = (
    ":root{color-scheme:light;--bg:#f6f8fd;--card:#ffffff;--subtle:#eff4fc;"
    "--border:#e0e8f3;--text:#202b3f;--strong:#25344b;--muted:#5c6f89;--accent:#587cb2}"
    "html[data-theme='dark']{color-scheme:dark;--bg:#0f1522;--card:#161f31;--subtle:#1b263b;"
    "--border:#27344b;--text:#edf2fa;--strong:#f6f9ff;--muted:#9aaac3;--accent:#7da5e0}"
    "*{box-sizing:border-box}"
    "body{background:var(--bg);color:var(--text);"
    "font:15px/1.75 Inter,'SF Pro Display',ui-sans-serif,system-ui,-apple-system,sans-serif;margin:0}"
    "nav{position:sticky;top:0;z-index:10;background:var(--card);padding:14px 6%;"
    "border-bottom:1px solid var(--border);display:flex;align-items:center;"
    "justify-content:space-between;gap:18px;flex-wrap:wrap}"
    ".nav-left,.nav-right{display:flex;align-items:center;gap:20px;flex-wrap:wrap}"
    ".brand{display:inline-flex;align-items:center;gap:9px;font-weight:750;color:var(--strong);"
    "letter-spacing:-.04em;text-decoration:none;font-size:17px}"
    ".brand img{width:30px;height:30px;padding:3px;border-radius:9px;"
    "background:linear-gradient(145deg,#162430,#1f3342);border:1px solid rgba(0,229,190,.28);"
    "box-shadow:0 2px 8px rgba(15,30,44,.14);object-fit:contain}"
    "html[data-theme='dark'] .brand img{background:rgba(0,229,190,.1);border-color:rgba(0,229,190,.28)}"
    "nav a{color:var(--muted);text-decoration:none;font-size:13px;font-weight:550}"
    "nav a:hover{color:var(--accent)}"
    ".theme-btn{width:34px;height:34px;border-radius:999px;border:1px solid var(--border);"
    "background:var(--subtle);color:var(--muted);cursor:pointer;font-size:14px}"
    ".nav-cta{padding:7px 14px;border-radius:999px;background:var(--strong);color:var(--card)!important;"
    "font-size:12px;font-weight:650}"
    ".nav-cta:hover{opacity:.9}"
    "main{max-width:920px;margin:32px auto;padding:34px 36px 48px;background:var(--card);"
    "border:1px solid var(--border);border-radius:18px}"
    "h1,h2,h3{color:var(--strong);line-height:1.28;letter-spacing:-.03em}"
    "a{color:var(--accent)}"
    "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--subtle);"
    "border:1px solid var(--border);padding:16px;border-radius:12px;font-size:13px}"
    "code{overflow-wrap:anywhere;background:var(--subtle);padding:2px 5px;border-radius:5px;font-size:.9em}"
    "pre code{background:transparent;padding:0}"
    "p,li{color:var(--text)}"
    "table{border-collapse:collapse;width:100%;margin:18px 0;font-size:14px}"
    "th,td{padding:9px 12px;text-align:left;border:1px solid var(--border)}"
    "th{background:var(--subtle);color:var(--strong)}"
    "blockquote{border-left:3px solid var(--accent);margin-left:0;padding:4px 0 4px 16px;color:var(--muted)}"
    "img{max-width:100%}"
    "@media(max-width:680px){main{margin:16px 12px;padding:22px 18px;border-radius:14px}}"
)
docs_target = OUT / "docs"
docs_target.mkdir(parents=True, exist_ok=True)
rendered = 0
for source in sorted(DOCS.rglob("*")):
    if not source.is_file():
        continue
    relative = source.relative_to(DOCS)
    target = docs_target / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.suffix.lower() != ".md":
        shutil.copy2(source, target)
        continue
    raw = source.read_text(encoding="utf-8")
    raw = re.sub(
        r"\]\(([^)\s]+)\.md((?:[#?][^)]*)?)\)",
        lambda match: "](" + match.group(1) + ".html" + match.group(2) + ")",
        raw,
    )
    body = markdown.markdown(raw, extensions=["fenced_code", "tables", "toc"])
    title = html.escape(source.stem)
    document = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="theme-color" content="#f6f8fd">'
        '<link rel="icon" type="image/x-icon" href="/favicon.ico?v=clean-teal-v2">'
        f"<title>{title} · CommandCore Docs</title><style>{style}</style>"
        '<script src="/site/theme.js?v=unified-20261219" defer></script>'
        '</head><body><nav><div class="nav-left">'
        '<a class="brand" href="/"><img src="/brand/commandcore-mark.png?v=clean-teal-v2" alt="">Command<span style="color:var(--accent)">Core</span></a>'
        '<a href="/#connect-mcp">Connect MCP</a>'
        '<a href="/docs/">Documentation</a>'
        '<a href="/docs/SELF_HOSTING.html">Self-hosting</a>'
        '<a href="https://github.com/bazobehram/commandcore" target="_blank" rel="noopener noreferrer">GitHub ↗</a>'
        '</div><div class="nav-right">'
        '<a href="/privacy">Privacy</a><a href="/terms">Terms</a>'
        '<a class="nav-cta" href="/workspace/">Open Workspace ↗</a>'
        '<button type="button" class="theme-btn" id="theme-toggle" aria-label="Switch theme" aria-pressed="false">☾</button>'
        f"</div></nav><main>{body}</main></body></html>"
    )
    target.with_suffix(".html").write_text(document, encoding="utf-8")
    rendered += 1
shutil.copy2(docs_target / "README.html", docs_target / "index.html")
assert (OUT / "app/index.html").is_file()
assert (OUT / "workspace/index.html").is_file()
assert (OUT / "docs/index.html").is_file()
assert list((OUT / "app").glob("main-*.js"))
assert list((OUT / "app").glob("styles-*.css"))
print(f"Static product bundle ready: {OUT}, docs={rendered}")
