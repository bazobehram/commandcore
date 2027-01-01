from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from collections.abc import Callable
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse, StreamingResponse

from .mcp_protocol import (
    LEGACY_PROTOCOLS,
    MODERN_PROTOCOL,
    _modernize,
    _rpc_error,
    _rpc_result,
    _tool_error,
    _tool_result,
    _validate_modern,
    _with_server_info,
)
from .mcp_task_ledger import UITaskLedger
from .mcp_ui_diagnostics import record_ui_resource_request
from .metrics import Metrics
from .models import Principal
from .owner_job_mcp import (
    APPROVAL_DEFINITIONS,
    APPROVAL_TOOL_NAMES,
    APPROVAL_UI_URI,
    OwnerJobMCP,
)
from .shell_receipt import SHELL_UI_URI, build_shell_card
from .tools import (
    DEVICE_TOOLS,
    TOOL_DEFINITIONS,
    ToolError,
    ToolService,
    operation_ui_context,
)
from .web_assets import web_asset

# v2 resource identities are deployed successfully in the canonical OAuth
# CommandCore plugin. Always retain the original v1 URI for old conversations,
# but advertise versioned resources to avoid UI-template cache collisions.
WORKSPACE_UI_URI = "ui://commandcore/workspace-0.12.0-b3.html"
ACTIVITY_UI_URI = WORKSPACE_UI_URI
ACTIVITY_UI_MIME = "text/html;profile=mcp-app"
COMMANDCORE_UI_URI = WORKSPACE_UI_URI
COMMANDCORE_UI_MIME = "text/html;profile=mcp-app"
OPERATION_UI_URI = "ui://commandcore/operation-0.12.0-b1.html"
TASK_UI_BUILD = "0.12.0+b26"
TASK_UI_URI = "ui://commandcore/task-0.12.0-b26.html"
RECEIPT_V1_URI = "ui://commandcore/operation-receipt-v1-20261112.html"
RECEIPT_V2_URI = "ui://commandcore/operation-receipt-v2-20261112.html"
RECEIPT_V3_URI = "ui://commandcore/operation-receipt-v3-20261112.html"
RECEIPT_V4_URI = "ui://commandcore/operation-receipt-v4-20261219.html"
RECEIPT_V5_URI = "ui://commandcore/operation-receipt-v5-20261219.html"
RECEIPT_V6_URI = "ui://commandcore/operation-receipt-v6-20261219.html"
RECEIPT_UI_URI = "ui://commandcore/operation-receipt-v7-20261222.html"
TIMELINE_UI_URI = "ui://commandcore/live-execution-v02-20261219.html"
TASK_UI_URIS = {
    "ui://commandcore/task-0.12.0-b26.html",
    "ui://commandcore/task-0.12.0-b25.html",
    "ui://commandcore/task-0.12.0-b24.html",
    "ui://commandcore/task-0.12.0-b23.html",
    "ui://commandcore/task-0.12.0-b22.html",
    "ui://commandcore/task-0.12.0-b21.html",
    "ui://commandcore/task-0.12.0-b20.html",
    "ui://commandcore/task-0.12.0-b19.html",
    "ui://commandcore/task-0.12.0-b18.html",
    "ui://commandcore/task-0.12.0-b17.html",
    "ui://commandcore/task-0.12.0-b16.html",
    "ui://commandcore/task-0.12.0-b15.html",
    "ui://commandcore/task-0.12.0-b14.html",
    "ui://commandcore/task-0.12.0-b13.html",
    "ui://commandcore/task-0.12.0-b12.html",
    "ui://commandcore/task-0.12.0-b11.html",
    "ui://commandcore/task-0.12.0-b10.html",
    TASK_UI_URI,
    "ui://commandcore/task-0.12.0-b9.html",
    "ui://commandcore/task-0.12.0-b8.html",
    "ui://commandcore/task-0.12.0-b7.html",
    "ui://commandcore/task-0.12.0-b6.html",
    "ui://commandcore/task-0.12.0-b4.html",
    "ui://commandcore/task-0.12.0-b1.html",
}
OPERATION_UI_URIS = {
    OPERATION_UI_URI,
    "ui://commandcore/operation-0.11.0-b3.html",
    "ui://commandcore/operation-0.11.0-b2.html",
    "ui://commandcore/operation-0.11.0-b1.html",
}
OPERATION_TOOLS = set(DEVICE_TOOLS)
# One small per-invocation view. No screenshots, raw input/output or polling.
RECEIPT_TOOLS = (
    OPERATION_TOOLS | {"devices.list", "devices.select", "devices.info", "auth.whoami"}
) - {
    "shell.exec",
    "shell.native",
    # Frequent read/poll operations stay visible in the task feed without
    # creating another embedded document per call.
    "fs.read",
    "fs.list",
    "fs.stat",
    "fs.search",
    "git.status",
    "git.diff",
    "git.log",
    "process.status",
    "process.list",
    "docker.ps",
    "activity.feed",
    "agents.observe",
    "process.output",
}


def _cc_receipt(tool, payload):
    """Return metadata only. Never copy credentials, shell stdout or raw args."""
    step = payload.get("activity_step") if isinstance(payload, dict) else None
    if not isinstance(step, dict):
        step = payload.get("_ui_operation") if isinstance(payload, dict) else None
    if not isinstance(step, dict):
        step = {}
    status = step.get("status") or (
        payload.get("status") if isinstance(payload, dict) else None
    )
    status = (
        status
        if status
        in {
            "ok",
            "completed",
            "returned",
            "running",
            "started",
            "error",
            "failed",
            "timeout",
            "canceled",
        }
        else "returned"
    )
    device = step.get("device")
    if not isinstance(device, str):
        device = ""
    if not device and isinstance(payload, dict):
        summary = payload.get("summary")
        prefix = tool + " on "
        if isinstance(summary, str) and summary.startswith(prefix):
            label = summary[len(prefix) :].rsplit(": ", 1)[0]
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,69}", label):
                device = label
    return {"tool": tool, "status": status, "device": device[:70]}


TASK_ACTION_TOOLS = OPERATION_TOOLS - {
    "process.output",
    "process.status",
    "process.list",
    "devices.list",
    "devices.select",
}
LEGACY_UI_RESOURCES = {
    **{
        uri: (COMMANDCORE_UI_MIME, "commandcore-widget.html", "Saved task")
        for uri in TASK_UI_URIS
        if uri != TASK_UI_URI
    },
    "ui://commandcore/workspace-0.12.0-b2.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Saved workspace",
    ),
    "ui://commandcore/workspace-0.12.0-b1.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Saved workspace",
    ),
    "ui://commandcore/task-0.12.0-b1.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Saved task",
    ),
    "ui://commandcore/operation-0.11.0-b3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Saved operation",
    ),
    "ui://commandcore/workspace-0.11.0-b3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Saved workspace",
    ),
    **{
        uri: (COMMANDCORE_UI_MIME, "commandcore-widget.html", "Saved operation")
        for uri in OPERATION_UI_URIS
        if uri != OPERATION_UI_URI
    },
    **{
        uri: (COMMANDCORE_UI_MIME, "commandcore-widget.html", "Previous workspace")
        for uri in (
            "ui://commandcore/workspace-0.11.0-b1.html",
            "ui://commandcore/workspace-0.11.0-b2.html",
        )
    },
    "ui://commandcore/workspace-0.10.3-b2.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous workspace",
    ),
    "ui://commandcore/workspace-0.10.3-b1.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous workspace",
    ),
    "ui://commandcore/workspace-0.10.2-b3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous workspace",
    ),
    "ui://commandcore/workspace-v8-state-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous workspace",
    ),
    "ui://commandcore/workspace-v8-approval-preview-20261018.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous approval inbox workspace",
    ),
    "ui://commandcore/workspace-premium-v7-static-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Prior UI workspace",
    ),
    "ui://commandcore/workspace-premium-v6-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous workspace",
    ),
    "ui://commandcore/workspace-premium-v5-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous UI version",
    ),
    "ui://commandcore/workspace-premium-v4-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Prior UI workspace",
    ),
    "ui://commandcore/workspace-premium-v3-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Prior workspace resource",
    ),
    "ui://commandcore/workspace-premium-v2-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "Previous CommandCore workspace",
    ),
    "ui://commandcore/workspace-premium-v1-20261017.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore previous premium workspace",
    ),
    "ui://commandcore/workspace-v8-7-4.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore previous workspace",
    ),
    "ui://commandcore/workspace-v8-7-3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.7.3 compatibility)",
    ),
    "ui://commandcore/workspace-v8-7-2.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.7.2 compatibility)",
    ),
    "ui://commandcore/workspace-v8-7-1.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.7.1 compatibility)",
    ),
    "ui://commandcore/workspace-v8-7.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.7 compatibility)",
    ),
    "ui://commandcore/workspace-v8-6.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.6 compatibility)",
    ),
    "ui://commandcore/workspace-v8-5.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.5 compatibility)",
    ),
    "ui://commandcore/workspace-v8-3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v8.3 compatibility)",
    ),
    "ui://commandcore/workspace-v6-r4.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v6.4 compatibility)",
    ),
    "ui://commandcore/workspace-v6.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v6 compatibility)",
    ),
    "ui://commandcore/activity-view-v2.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Activity (v2 compatibility)",
    ),
    "ui://commandcore/activity-view-v4.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Activity (V5.2 compatibility)",
    ),
    "ui://commandcore/live-views-v3.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore workspace (v3 compatibility)",
    ),
    "ui://commandcore/activity-view-v1.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Activity (legacy)",
    ),
    "ui://commandcore/activity-view-v3.html": (
        ACTIVITY_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Activity (v3 compatibility)",
    ),
    "ui://commandcore/live-views-v1.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Live Views (legacy)",
    ),
    "ui://commandcore/live-views-v2.html": (
        COMMANDCORE_UI_MIME,
        "commandcore-widget.html",
        "CommandCore Live Views (v2 compatibility)",
    ),
}

CARD_STYLE = '<style id="cc-operation-card-style">\nbody[data-cc-operation-compact=true]{border-radius:12px!important;min-height:0!important;max-width:940px!important;background:var(--cc-card)!important}\nbody[data-cc-operation-compact=true]>:not(#cc-step):not(script):not(style){display:none!important}\n#cc-step{display:none;border:1px solid var(--cc-line);border-radius:12px;overflow:hidden;font:12px/1.45 system-ui,sans-serif;color:var(--cc-text);background:var(--cc-card)}\nbody[data-cc-operation-compact=true] #cc-step{display:block}\n#cc-step-head{display:flex;align-items:center;gap:8px;padding:4px 8px;min-width:0}\n#cc-step-mark{width:7px;height:7px;background:#929298;border-radius:50%;flex:none}\n#cc-step[data-status=ok] #cc-step-mark{background:var(--cc-ok)}\n#cc-step[data-status=error] #cc-step-mark{background:var(--cc-fail)}\n#cc-step-tool{font-weight:650;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}\n#cc-step-device{color:var(--cc-muted);font:10px/1.4 ui-monospace,monospace;max-width:30%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n#cc-step-expand{flex:none;min-width:40px;min-height:40px;font-size:17px;padding:3px 8px}\n#cc-step-summary{padding:0 8px 5px;color:var(--cc-muted);overflow-wrap:anywhere;font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n#cc-step-details{padding:0 8px 5px}#cc-step-details summary{color:var(--cc-muted);font-size:11px}\n#cc-step-context{white-space:pre-wrap;overflow-wrap:anywhere;font:11px/1.6 ui-monospace,monospace;padding-top:6px}\n#cc-step-preview{display:block;width:100%;max-height:180px;object-fit:contain;background:#17181b;border-top:1px solid var(--cc-line)}\n#cc-step-caption{display:block;padding:7px 12px;color:var(--cc-muted);font-size:10px;border-top:1px solid var(--cc-line)}\n#cc-step-back{min-width:30px;min-height:34px;padding:3px 7px}\n@media(prefers-color-scheme:light){#cc-step{background:var(--color-background-secondary,#f7f7f8);color:var(--color-text-primary,#202124)}#cc-step-summary,#cc-step-device,#cc-step-details summary,#cc-step-caption{color:var(--color-text-secondary,#62646b)}}\n</style>\n'
CARD_BODY = '\n<section id="cc-step" aria-label="CommandCore operation" data-status="pending">\n <div id="cc-step-head"><span id="cc-step-mark" aria-hidden="true"></span><strong id="cc-step-tool">CommandCore</strong><span id="cc-step-device">—</span><button id="cc-step-expand" type="button" aria-label="Expand operation in CommandCore" title="Open full workspace">⤢</button></div>\n <div id="cc-step-summary" role="status">Loading operation details…</div>\n <details id="cc-step-details" hidden><summary>Command &amp; target</summary><div id="cc-step-context"></div></details>\n <img id="cc-step-preview" alt="Browser screenshot returned by this operation" hidden>\n <small id="cc-step-caption" hidden>Snapshot of this step · expand for live Browser</small>\n</section>\n'
CARD_RUNTIME = "\n<script id=\"cc-operation-card-runtime\">\n(()=>{\n \"use strict\";\n const by=id=>document.getElementById(id),root=by('cc-step');\n let kind='activity',boundOperation=null,displaySequence=0;\n const clean=(s,n=180)=>typeof s==='string'?s.slice(0,n):'';\n function envelope(raw){\n  let value=raw||{};\n  for(let i=0;i<4;i++){\n   const next=value.call_tool_result||value.mcp_tool_result||(value.result?.structuredContent?value.result:null);\n   if(!next)break;value=next;\n  }\n  return value;\n }\n function recordedResult(r){\n  const data=r.structuredContent||r;\n  if(!data||typeof data!=='object')return null;\n  // Rehydrate only this saved result. Never use latest account feed rows,\n  // raw commands, file content, browser control tokens or another card.\n  const match=typeof data.summary==='string'?data.summary.match(/^([a-z][a-z0-9_.]+) on ([^\\n]{1,100}): [a-z_]+$/):null;\n  if(match&&typeof data.execution_id==='string')return {tool:match[1],kind:'activity',device:match[2],execution_id:data.execution_id,status:data.status||'returned',exit_code:data.exit_code};\n  if(r.isError||data.error)return {tool:'CommandCore result',status:'error'};\n  if(typeof data.state==='string'&&('url' in data||'session_id' in data))return {tool:'Browser result',kind:'browser',status:'returned'};\n  return null;\n }\n function render(raw){\n  const outer=envelope(raw),r=outer?.result?.structuredContent?outer.result:outer;\n  const meta=r?._meta||{};\n  const op=meta['commandcore/operation']||raw?.['commandcore/operation']||(!boundOperation?recordedResult(r):null);\n  if(!op||typeof op.tool!=='string')return;\n  if(boundOperation?.operation_id&&op.operation_id&&boundOperation.operation_id!==op.operation_id)return;\n  // This result is the sole source of the compact card. Never read latest feed\n  // rows, another widget's state, raw input arguments or shell stdout here.\n  boundOperation=op;kind=op.kind==='browser'?'browser':'activity';\n  by('cc-step-tool').textContent=op.tool;\n  by('cc-step-device').textContent=kind==='browser'?'Browser worker':clean(op.device,80)||'Device not reported';\n  const status=r.isError||['error','failed','timeout','agent_disconnected','disconnected','canceled','stopped','interrupted'].includes(op.status)||(Number.isInteger(op.exit_code)&&op.exit_code!==0)?'error':['running','started'].includes(op.status)?'running':['ok','completed'].includes(op.status)?'ok':'returned';\n  root.dataset.status=status;\n  let label=({ok:'Completed',error:'Failed',running:'Running',returned:'Returned'})[status];\n  if(Number.isFinite(op.duration_ms))label+=' · '+(op.duration_ms>=1000?(op.duration_ms/1000).toFixed(1)+'s':op.duration_ms+'ms');\n  if(Number.isInteger(op.exit_code))label+=' · exit '+op.exit_code;\n  by('cc-step-summary').textContent=label;\n  const d=op.detail&&typeof op.detail==='object'?op.detail:{};\n  let target=clean(d.path||d.cwd||d.command_name,500);\n  if(kind==='browser'&&typeof (r.structuredContent||r)?.url==='string'){try{const u=new URL((r.structuredContent||r).url);if(!u.username&&!u.password)target=u.origin+u.pathname;}catch(_){}}\n  if(target){by('cc-step-summary').textContent=label+' · '+target;by('cc-step-summary').title=target;}\n  const lines=[];\n  for(const [key,name] of [['command_name','Command'],['cwd','Folder'],['path','File'],['destination','Target'],['verified_effect','Effect']]){\n   if(typeof d[key]==='string'&&d[key])lines.push(name+' · '+clean(d[key],500));\n  }\n  if(lines.length&&op.execution_id)lines.push('Execution · '+clean(op.execution_id,80));\n  by('cc-step-context').textContent=lines.join('\\n');by('cc-step-details').hidden=!lines.length;\n  const image=(r.content||[]).find(x=>x.type==='image'&&x.mimeType==='image/png'&&/^[A-Za-z0-9+/=]+$/.test(x.data||''));\n  const privateControl=r.structuredContent?.state==='awaiting_human';\n  by('cc-step-preview').hidden=true;by('cc-step-preview').removeAttribute('src');by('cc-step-caption').hidden=true;\n  if(kind==='browser'&&image&&!privateControl){\n   by('cc-step-preview').src='data:image/png;base64,'+image.data;by('cc-step-preview').hidden=false;by('cc-step-caption').hidden=false;\n  }else if(kind==='browser'&&privateControl){by('cc-step-summary').textContent='Private human control · screen hidden';}\n }\n function hostMode(mode){\n  if(typeof window.openai?.requestDisplayMode==='function')return Promise.resolve(window.openai.requestDisplayMode({mode})).catch(()=>{});\n  // Shared MCP Apps bridge; absence or rejection keeps a usable local view.\n  window.parent.postMessage({jsonrpc:'2.0',id:'cc-step-mode-'+(++displaySequence),method:'ui/request-display-mode',params:{mode}},'*');\n  return Promise.resolve();\n }\n function expand(){\n  document.body.dataset.ccOperationCompact='false';document.body.dataset.ccMinimized='false';\n  document.getElementById('activity-tab')?.click();\n  hostMode('fullscreen');\n }\n by('cc-step-expand').addEventListener('click',expand);\n const back=document.createElement('button');back.id='cc-step-back';back.type='button';back.textContent='↙';\n back.title='Back to this operation';back.setAttribute('aria-label','Back to operation card');document.querySelector('header').append(back);\n back.addEventListener('click',()=>{document.body.dataset.ccOperationCompact='true';hostMode('inline');});\n window.addEventListener('message',e=>{\n  if(e.source!==window.parent)return;\n  if(e.data?.method==='ui/notifications/tool-result')render(e.data.params);\n  if(e.data?.method==='ui/notifications/tool-input'&&!boundOperation){\n   root.dataset.status='running';by('cc-step-summary').textContent='Running this operation…';\n  }\n });\n window.addEventListener('openai:set_globals',e=>{\n  const g=e.detail?.globals||{};render(g.toolResponseMetadata||{});if(!boundOperation)render(g.toolOutput||{});\n });\n render(window.openai?.toolResponseMetadata||{});\n if(!boundOperation)render(window.openai?.toolOutput||{});\n setTimeout(()=>{if(!boundOperation)by('cc-step-summary').textContent='Operation details unavailable in this view. No command was rerun.';},5000);\n})();\n</script>\n"


def _operation_html(html: str) -> str:
    return (
        html.replace("</head>", CARD_STYLE + "</head>", 1)
        .replace("<body>", '<body data-cc-operation-compact="true">' + CARD_BODY, 1)
        .replace("</body>", CARD_RUNTIME + "</body>", 1)
    )


_LOGGER = logging.getLogger(__name__)


def _extract_host_session(request: Request, call_meta: dict[str, Any]) -> str | None:
    """Resolve client-neutral conversation/session identifier without assuming ChatGPT."""
    headers = getattr(request, "headers", None) or {}
    for candidate in (
        call_meta.get("openai/session"),
        call_meta.get("io.modelcontextprotocol/sessionId"),
        call_meta.get("sessionId"),
        call_meta.get("conversationId"),
        call_meta.get("claude/session"),
        call_meta.get("anthropic/session"),
        headers.get("mcp-session-id"),
        headers.get("Mcp-Session-Id"),
    ):
        if isinstance(candidate, str) and candidate:
            return candidate
    if _LOGGER.isEnabledFor(logging.DEBUG):
        meta_keys = sorted(str(k) for k in call_meta)[:24]
        header_keys = sorted(
            str(k).lower()
            for k in headers
            if "session" in str(k).lower() or "mcp" in str(k).lower()
        )[:16]
        _LOGGER.debug(
            "MCP request missing explicit host session (meta_keys=%s, header_keys=%s)",
            meta_keys,
            header_keys,
        )
    return None


def _step_up_scope_string(granted_scopes: Any, required: str) -> str:
    """Build cumulative non-admin OAuth scope union per MCP 2025-11-25 step-up guidance."""
    from .auth import ADMIN_SCOPE, ALL_SCOPES

    granted = set(granted_scopes or ())
    ordered = [
        scope
        for scope in ALL_SCOPES
        if scope != ADMIN_SCOPE and (scope in granted or scope == required)
    ]
    if ordered:
        return " ".join(ordered)
    return required


def _uses_http_scope_challenge(
    version_header: str | None, modern: bool, call_meta: dict[str, Any]
) -> bool:
    """Use RFC 6750 / MCP 2025-11-25 HTTP 403 step-up for standard 2025-11-25 clients.

    Preserve HTTP 200 tool-level `_meta["mcp/www_authenticate"]` for modern
    (2026-07-28) clients, explicit OpenAI Apps SDK metadata callers, and
    pre-2025-11-25 legacy protocol clients.
    """
    if modern or version_header != "2025-11-25":
        return False
    return not any(isinstance(k, str) and k.startswith("openai/") for k in call_meta)


def _valid_session_header(value: Any) -> str | None:
    if (
        isinstance(value, str)
        and 1 <= len(value) <= 256
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        return value
    return None


TASK_STYLE = '<style id="cc-task-style">\n:root{--cc-ng-bg:#1e2226;--cc-ng-sf:#252a2f;--cc-ng-sh:#2d3339;--cc-ng-bd:#31383f;--cc-ng-tx:#eef2f1;--cc-ng-mt:#98a3a0;--cc-ng-ac:#00e5be;--cc-ng-ok:#5ae2a3;--cc-ng-run:#00e5be;--cc-ng-upd-bg:rgba(240,180,76,.14);--cc-ng-upd-fg:#f4c167;--cc-ng-upd-bd:rgba(240,180,76,.34);--cc-ng-err:#ff8a9b}\n@media(prefers-color-scheme:light){:root:not([data-theme=dark]){--cc-ng-bg:#f4f7f6;--cc-ng-sf:#e9efed;--cc-ng-sh:#dfe8e5;--cc-ng-bd:#cddad5;--cc-ng-tx:#161d1b;--cc-ng-mt:#51605c;--cc-ng-ac:#0a8a75;--cc-ng-ok:#11754a;--cc-ng-run:#0a8a75;--cc-ng-upd-bg:#fdf2dc;--cc-ng-upd-fg:#9c5d00;--cc-ng-upd-bd:#ebd09b;--cc-ng-err:#c4323b}}\n:root[data-theme=light]{--cc-ng-bg:#f4f7f6;--cc-ng-sf:#e9efed;--cc-ng-sh:#dfe8e5;--cc-ng-bd:#cddad5;--cc-ng-tx:#161d1b;--cc-ng-mt:#51605c;--cc-ng-ac:#0a8a75;--cc-ng-ok:#11754a;--cc-ng-run:#0a8a75;--cc-ng-upd-bg:#fdf2dc;--cc-ng-upd-fg:#9c5d00;--cc-ng-upd-bd:#ebd09b;--cc-ng-err:#c4323b}\n:root[data-theme=dark]{--cc-ng-bg:#1e2226;--cc-ng-sf:#252a2f;--cc-ng-sh:#2d3339;--cc-ng-bd:#31383f;--cc-ng-tx:#eef2f1;--cc-ng-mt:#98a3a0;--cc-ng-ac:#00e5be;--cc-ng-ok:#5ae2a3;--cc-ng-run:#00e5be;--cc-ng-upd-bg:rgba(240,180,76,.14);--cc-ng-upd-fg:#f4c167;--cc-ng-upd-bd:rgba(240,180,76,.34);--cc-ng-err:#ff8a9b}\nhtml:has(body[data-cc-task-compact=true]){background:var(--cc-ng-bg)!important}\nbody[data-cc-task-compact=true]{display:block!important;border:0!important;padding:0!important;height:auto!important;min-height:0!important;max-width:940px!important;background:var(--cc-ng-bg)!important;color:var(--cc-ng-tx)!important;border-radius:12px!important}\nbody[data-cc-task-compact=true]>:not(#cc-task):not(script):not(style){display:none!important}\n#cc-task{display:none;border:1px solid var(--cc-ng-bd);border-left:3px solid var(--cc-ng-ac);border-radius:12px;background:var(--cc-ng-bg);color:var(--cc-ng-tx);font:12px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,system-ui,sans-serif;overflow:hidden;transition:border-color .25s ease,box-shadow .25s ease}\n#cc-task.cc-flash{animation:cc-flash .9s cubic-bezier(.22,1,.36,1)}\nbody[data-cc-task-compact=true] #cc-task{display:block}\n#cc-task-rail{position:relative;height:2px;width:100%;overflow:hidden;background:transparent}\n#cc-task[data-state=running] #cc-task-rail::after{content:"";position:absolute;inset:0;width:35%;background:linear-gradient(90deg,transparent,var(--cc-ng-ac),transparent);animation:cc-rail 1.8s cubic-bezier(.4,0,.2,1) infinite}\n#cc-task[data-state=ok] #cc-task-rail{background:linear-gradient(90deg,var(--cc-ng-ac),transparent 70%);opacity:.35}\n#cc-task-head{display:flex;align-items:center;gap:8px;padding:8px 12px 4px;min-width:0}\n#cc-task-dot{width:8px;height:8px;flex:none;border-radius:50%;background:var(--cc-ng-mt)}\n#cc-task[data-state=running] #cc-task-dot{background:var(--cc-ng-ac);animation:cc-sonar 1.6s ease-out infinite}\n#cc-task[data-state=ok] #cc-task-dot{background:var(--cc-ng-ok)}\n#cc-task[data-state=error] #cc-task-dot{background:var(--cc-ng-err)}\n@keyframes cc-sonar{0%{box-shadow:0 0 0 0 rgba(0,229,190,.6)}70%{box-shadow:0 0 0 6px rgba(0,229,190,0)}100%{box-shadow:0 0 0 0 rgba(0,229,190,0)}}\n@keyframes cc-rail{0%{transform:translateX(-100%)}100%{transform:translateX(350%)}}\n@keyframes cc-flash{0%{box-shadow:inset 0 0 0 2px var(--cc-ng-ac);border-color:var(--cc-ng-ac)}100%{box-shadow:inset 0 0 0 0 transparent}}\n@keyframes cc-pop{0%{opacity:0;transform:scale(.88)}65%{opacity:1;transform:scale(1.04)}100%{opacity:1;transform:scale(1)}}\n@keyframes cc-in{0%{opacity:0;transform:translateY(-4px)}100%{opacity:1;transform:translateY(0)}}\n@media(prefers-reduced-motion:reduce){#cc-task *,#cc-task *::before,#cc-task *::after,#cc-task{animation:none!important;transition:none!important}}\n#cc-task-title{font-size:13px;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:650}\n#cc-task-updated{font-size:10px;font-weight:600;padding:1px 6px;border-radius:99px;background:var(--cc-ng-upd-bg);color:var(--cc-ng-upd-fg);border:1px solid var(--cc-ng-upd-bd);white-space:nowrap;flex:none;animation:cc-pop .26s cubic-bezier(.22,1,.36,1)}\n#cc-task-elapsed{font:11px/1.4 ui-monospace,monospace;color:var(--cc-ng-mt);white-space:nowrap;flex:none;font-variant-numeric:tabular-nums}\n#cc-task-elapsed:empty{display:none}\n#cc-task-device{padding:2px 6px;border:1px solid var(--cc-ng-bd);border-radius:6px;max-width:30%;background:var(--cc-ng-sf);color:var(--cc-ng-mt);font:10.5px/1.4 ui-monospace,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n#cc-task-device:empty{display:none}\n#cc-task-expand{min-height:32px!important;min-width:32px!important;padding:2px 6px!important;font-size:15px;flex:none;background:var(--cc-ng-sf)!important;border:1px solid var(--cc-ng-bd)!important;color:var(--cc-ng-tx)!important;border-radius:8px!important}\n#cc-task-summary{padding:0 12px 8px;color:var(--cc-ng-mt);font-size:11.5px;overflow-wrap:anywhere}\n#cc-task-steps{padding:0;font-size:12px;border-top:1px solid var(--cc-ng-bd)}\n#cc-task-steps>summary{background:var(--cc-ng-sf);color:var(--cc-ng-mt);cursor:pointer;min-height:32px;padding:6px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;list-style:none;user-select:none;font-weight:550;transition:background .15s,color .15s}\n#cc-task-steps>summary:hover{background:var(--cc-ng-sh);color:var(--cc-ng-tx)}\n#cc-task-steps>summary::-webkit-details-marker{display:none}\n#cc-task-steps[open]>summary{color:var(--cc-ng-ac);border-bottom:1px solid var(--cc-ng-bd)}\n#cc-task-list{list-style:none;padding:6px 10px 8px;margin:0;max-height:360px;overflow-y:auto;display:grid;gap:5px;animation:cc-in .22s cubic-bezier(.22,1,.36,1)}\n#cc-task-list li{border:1px solid var(--cc-ng-bd);border-left:2px solid transparent;border-radius:8px;background:var(--cc-ng-sf);padding:2px 4px;overflow-wrap:anywhere;transition:border-color .18s}\n#cc-task-list li:hover{border-left-color:var(--cc-ng-ac)}\n#cc-task-list li.cc-op-flash{animation:cc-flash .9s cubic-bezier(.22,1,.36,1),cc-in .24s cubic-bezier(.22,1,.36,1)}\n.cc-op{display:block}\n.cc-op-toggle{width:100%;display:flex;align-items:center;gap:6px;cursor:pointer;padding:4px 5px;min-height:28px;border:0!important;background:transparent!important;color:var(--cc-ng-tx)!important;text-align:left;border-radius:6px;font:inherit}\n.cc-op-toggle:hover{background:var(--cc-ng-sh)!important}\n.cc-op-icon{width:15px;flex:none;text-align:center;font-size:11px}\n.cc-op[data-status=ok] .cc-op-icon{color:var(--cc-ng-ok)}\n.cc-op[data-status=running] .cc-op-icon{color:var(--cc-ng-ac)}\n.cc-op[data-status=error] .cc-op-icon{color:var(--cc-ng-err)}\n.cc-op-name{font-weight:600;white-space:nowrap;flex:none}\n.cc-op-hint{color:var(--cc-ng-mt);font:11px/1.35 ui-monospace,monospace;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.cc-op-dur{color:var(--cc-ng-mt);font:10px/1.3 ui-monospace,monospace;white-space:nowrap;flex:none;font-variant-numeric:tabular-nums}\n.cc-op-chev{color:var(--cc-ng-ac);font-size:10px;flex:none}\n.cc-op-body{margin:4px 5px 6px 21px;padding:7px 9px;border:1px solid var(--cc-ng-bd);border-radius:8px;background:var(--cc-ng-bg);display:grid;gap:6px;animation:cc-in .2s cubic-bezier(.22,1,.36,1)}\n.cc-op-meta{display:flex;flex-wrap:wrap;gap:6px 10px;font-size:10px;color:var(--cc-ng-mt)}\n.cc-op-term{position:relative;background:#131619;color:#e8ecef;border:1px solid #2b3238;border-radius:7px;padding:7px 9px;overflow:auto;max-height:180px;font:11px/1.5 ui-monospace,Consolas,monospace}\n.cc-op-copy{position:sticky;top:0;float:right;margin:0 0 4px 8px;padding:2px 7px;font:550 10px/1.3 -apple-system,system-ui,sans-serif;background:#1e2429;color:#9eb0ac;border:1px solid #303a40;border-radius:5px;cursor:pointer}\n.cc-op-copy:hover{color:#eef2f1;border-color:#00e5be}\n.cc-op-cmd{color:#2ef2ce;white-space:pre-wrap;overflow-wrap:anywhere}\n.cc-op-out{margin:6px 0 0;padding-top:6px;border-top:1px solid #262e33;white-space:pre-wrap;word-break:break-word;font:inherit}\n.cc-op-err{margin:4px 0 0;color:#ff94a2;white-space:pre-wrap;word-break:break-word;font:inherit}\n.cc-op-diff{font:11px/1.45 ui-monospace,monospace;color:var(--cc-ng-tx);background:var(--cc-ng-sf);padding:5px 7px;border-radius:6px;overflow-wrap:anywhere}\n.cc-op-note{font-size:10px;color:var(--cc-ng-mt)}\n.cc-op-stop{justify-self:start;min-height:28px;padding:3px 10px;font-size:11px;border-color:var(--cc-ng-err)!important;color:var(--cc-ng-err)!important;background:transparent!important}\n#cc-task-preview{width:100%;max-height:260px;object-fit:contain;background:#131619;border-top:1px solid var(--cc-ng-bd)}\n#cc-task-caption{display:block;padding:5px 12px;color:var(--cc-ng-mt);font-size:10px}\n#cc-task-retry{margin:6px 10px 8px;min-height:34px;font-size:11px;background:var(--cc-ng-sf)!important;border:1px solid var(--cc-ng-bd)!important;color:var(--cc-ng-tx)!important}\n#cc-task-back{min-height:40px;min-width:36px;padding:3px 7px}\n#cc-task :is(button,summary):focus-visible{outline:2px solid var(--cc-ng-ac);outline-offset:-2px}\n#cc-task [hidden]{display:none!important}\n</style>'
TASK_BODY = '<section id="cc-task" aria-label="CommandCore live task" data-state="waiting">\n <div id="cc-task-rail" aria-hidden="true"></div>\n <div id="cc-task-head"><span id="cc-task-dot" aria-hidden="true"></span><strong id="cc-task-title">CommandCore</strong><span id="cc-task-updated" hidden>Updated</span><span id="cc-task-elapsed" aria-label="Elapsed time"></span><span id="cc-task-device"></span><button id="cc-task-expand" type="button" aria-label="Expand task in CommandCore" title="Show task details">⤢</button></div>\n <div id="cc-task-summary" role="status">Loading this task…</div>\n <details id="cc-task-steps" hidden><summary id="cc-task-steps-summary">Show details ▾</summary><ol id="cc-task-list"></ol><button id="cc-task-retry" type="button" hidden>Retry live updates</button></details>\n <img id="cc-task-preview" alt="Browser preview for this conversation" hidden><small id="cc-task-caption" hidden></small>\n</section>'
TASK_RUNTIME = (
    '<script id="cc-task-runtime">\n'
    "(()=>{\n"
    " 'use strict';\n"
    " const by=id=>document.getElementById(id),root=by('cc-task');\n"
    " let widgetId='',id='',viewer='',task=null,generation=0,busy=false,timer=null,clockTimer=null,failures=0,renewed=false,userToggledSteps=false,flashTimer=null,lastRowCount=0;\n"
    " const openOps=new Set(),stoppingOps=new Set(),seenOpSigs=new Map();\n"
    " function applyTheme(ctx){if(!ctx||typeof ctx!=='object')return;if(ctx.theme==='dark'||ctx.theme==='light')document.documentElement.dataset.theme=ctx.theme;}\n"
    " if(window.openai?.theme)applyTheme({theme:window.openai.theme});\n"
    " function flashUpdated(){root.classList.remove('cc-flash');void root.offsetWidth;root.classList.add('cc-flash');by('cc-task-updated').hidden=false;clearTimeout(flashTimer);flashTimer=setTimeout(()=>{by('cc-task-updated').hidden=true;},1800);}\n"
    " function syncStepsLabel(){const open=by('cc-task-steps').open;const n=lastRowCount;const base=n?(task?.ended!=null?'Execution history ('+n+')':'Activity timeline ('+n+')'):'Details';by('cc-task-steps-summary').textContent=base+' · '+(open?'Hide details ▴':'Show details ▾');}\n"
    " const clean=(x,n=160)=>typeof x==='string'?x.slice(0,n):'';\n"
    " const label=tool=>({'shell.exec':'Command','system.metrics':'Device resources','system.info':'Device information','fs.read':'Read file','fs.write':'Write file','fs.patch':'Edit file','fs.list':'List files','fs.stat':'Inspect file','fs.search':'Search files','fs.copy':'Copy file','fs.move':'Move file','fs.delete':'Delete file','process.start':'Start process','process.stop':'Stop process','git.status':'Git status','git.diff':'Git diff','git.log':'Git log','git.run':'Git command','docker.ps':'Docker containers','desktop.windows':'Desktop windows','screen.capture':'Screen capture','clipboard.read':'Read clipboard','clipboard.write':'Write clipboard','transfer.upload':'Upload file','transfer.download':'Download file'})[tool]||tool||'CommandCore';\n"
    " const normalized=raw=>{let v=raw||{};for(let i=0;i<4;i++){const next=v.call_tool_result||v.mcp_tool_result||(v.result?.structuredContent?v.result:null);if(!next)break;v=next;}return v;};\n"
    " const data=raw=>{const r=normalized(raw);return r.structuredContent||r;};\n"
    " const active=()=>!document.hidden&&!window.__ccWorkspaceSuspended&&document.body.dataset.ccTaskCompact==='true';\n"
    " const fmtElapsed=secs=>{if(!Number.isFinite(secs)||secs<0)return '';const s=Math.floor(secs);if(s<60)return s+'s';const m=Math.floor(s/60);if(m<60)return m+'m '+(s%60)+'s';return Math.floor(m/60)+'h '+(m%60)+'m';};\n"
    " const fmtDur=ms=>!Number.isFinite(ms)?'':ms>=1000?(ms/1000).toFixed(1)+'s':Math.round(ms)+'ms';\n"
    " function syncClock(){\n"
    "  clearInterval(clockTimer);clockTimer=null;\n"
    "  const node=by('cc-task-elapsed');\n"
    "  if(!task||!Number.isFinite(task.started)||task.started<=0){node.textContent='';return;}\n"
    "  const paint=()=>{if(!task||!Number.isFinite(task.started))return;const end=typeof task.ended==='number'&&Number.isFinite(task.ended)?task.ended:Date.now()/1000;node.textContent=fmtElapsed(Math.max(0,end-task.started));};\n"
    "  paint();\n"
    "  if(active()&&task.ended==null&&task.running>0&&failures<3)clockTimer=setInterval(()=>{if(!active()||!task||task.ended!=null||task.running<=0){clearInterval(clockTimer);clockTimer=null;return;}paint();},1000);\n"
    " }\n"
    " function imageOff(){by('cc-task-preview').hidden=true;by('cc-task-preview').removeAttribute('src');by('cc-task-caption').hidden=true;}\n"
    " function schedule(delay=1500){clearTimeout(timer);if(active()&&id&&task?.ended==null&&failures<3&&quietPolls<24)timer=setTimeout(poll,delay);}\n"
    " let lastSaved='',lastRows='',quietPolls=0;\n"
    " function summarySnapshot(events){\n"
    "  const total=Number.isSafeInteger(task?.total)&&task.total>=0?task.total:0;\n"
    "  return {version:1,task:{id,total,running:Number.isSafeInteger(task?.running)?Math.max(0,task.running):0,failed:Number.isSafeInteger(task?.failed)?Math.max(0,task.failed):0,ended:typeof task?.ended==='number'&&Number.isFinite(task.ended)?task.ended:null,last_tool:clean(task?.last_tool,80),device:clean(task?.device,80)},events:(Array.isArray(events)?events:[]).slice(0,3).map(row=>({tool:clean(row?.tool,80),status:clean(row?.status,32),device:clean(row?.device,80)}))};\n"
    " }\n"
    " function saveSummary(events){\n"
    "  if(typeof window.openai?.setWidgetState!=='function')return;\n"
    "  const saved=summarySnapshot(events),signature=JSON.stringify(saved);if(signature===lastSaved)return;\n"
    "  lastSaved=signature;\n"
    "  try{const existing=window.openai.widgetState;Promise.resolve(window.openai.setWidgetState({...((existing&&typeof existing==='object'&&!Array.isArray(existing))?existing:{}),ccTaskSummary:saved})).catch(()=>{});}catch(_){}\n"
    " }\n"
    " function restoredSummary(next){\n"
    "  const saved=window.openai?.widgetState?.ccTaskSummary,t=saved?.task;\n"
    "  if(saved?.version!==1||t?.id!==next||!Number.isSafeInteger(t.total)||t.total<0||!Number.isSafeInteger(t.running)||t.running<0||!Number.isSafeInteger(t.failed)||t.failed<0||t.failed>t.total)return null;\n"
    "  if(t.ended!==null&&!(typeof t.ended==='number'&&Number.isFinite(t.ended)&&t.ended>0&&t.running===0))return null;\n"
    "  return {task:{id:next,total:t.total,running:t.running,failed:t.failed,ended:t.ended,last_tool:clean(t.last_tool,80),device:clean(t.device,80)},events:(Array.isArray(saved.events)?saved.events:[]).slice(0,3).map(row=>({tool:clean(row?.tool,80),status:clean(row?.status,32),device:clean(row?.device,80)}))};\n"
    " }\n"
    " function archived(){\n"
    "  failures=3;clearTimeout(timer);clearInterval(clockTimer);clockTimer=null;imageOff();root.dataset.state=task?.failed?'error':'waiting';\n"
    "  const count=Number.isSafeInteger(task?.total)?task.total:0;\n"
    "  by('cc-task-summary').textContent='Saved task · '+count+' call'+(count===1?'':'s')+(task?.failed?' · '+task.failed+' need review':'');\n"
    "  by('cc-task-retry').hidden=true;by('cc-task-expand').hidden=true;\n"
    " }\n"
    " function opState(s){return ['ok','completed','returned'].includes(s)?'ok':['running','started'].includes(s)?'running':'error';}\n"
    " function opIcon(s){const st=opState(s);return st==='ok'?'✓':st==='running'?'⏳':'✗';}\n"
    " function statusWord(s){return ({ok:'Completed',completed:'Completed',started:'Running',running:'Running',timeout:'Timed out',agent_disconnected:'Disconnected',error:'Failed',failed:'Failed',canceled:'Canceled',stopped:'Stopped',interrupted:'Interrupted'})[s]||'Returned';}\n"
    " function accept(raw){\n"
    "  const r=normalized(raw),p=data(r),next=p.task_id||p.task?.id;\n"
    "  const incoming=clean(r._meta?.['openai/widgetSessionId']||raw?.['openai/widgetSessionId'],160);\n"
    "  if(typeof next!=='string'||!/^[a-f0-9-]{36}$/i.test(next))return;\n"
    "  if(widgetId&&incoming&&widgetId!==incoming)return;\n"
    "  if(id&&id!==next){\n"
    "   if(!widgetId||incoming!==widgetId)return;\n"
    "   generation++;clearTimeout(timer);clearInterval(clockTimer);clockTimer=null;imageOff();viewer='';task=null;id='';openOps.clear();stoppingOps.clear();lastRows='';\n"
    "  }\n"
    "  if(!widgetId&&incoming)widgetId=incoming;\n"
    "  const changed=!id;id=next;window.__ccTaskId=id;\n"
    "  if(p.session_available===true&&typeof p.session_ref==='string')viewer=p.session_ref;\n"
    "  if(changed){generation++;failures=0;renewed=false;quietPolls=0;}\n"
    "  if(p.task&&p.task.id===id&&!(task?.ended!=null&&p.task.ended==null)&&!(failures>=3&&p.task.ended==null)){\n"
    "   const saved=changed&&p.task.ended==null?restoredSummary(id):null;\n"
    "   if(p.task.ended!=null&&task?.ended==null){generation++;clearTimeout(timer);}\n"
    "   task=saved?.task||p.task;render(saved?.events||p.events||[]);\n"
    "  }\n"
    "  if(viewer&&window.__ccAcceptViewer)window.__ccAcceptViewer({session_available:true,session_ref:viewer});\n"
    "  if(changed)poll();\n"
    " }\n"
    " async function stopManagedProcess(btn,procId,deviceId){\n"
    "  if(!procId||stoppingOps.has(procId))return;\n"
    "  stoppingOps.add(procId);btn.disabled=true;btn.textContent='Stopping…';\n"
    "  try{\n"
    "   const args={process_id:procId};if(deviceId)args.device_id=deviceId;\n"
    "   await call('process.stop',args);\n"
    "   btn.textContent='Stopped';quietPolls=0;poll();\n"
    "  }catch(_){stoppingOps.delete(procId);btn.disabled=false;btn.textContent='⏹ Stop';}\n"
    " }\n"
    " function renderOpRow(row,idx,changedSet){\n"
    "  const opKey=clean(row.operation_id||row.id||('row-'+idx+'-'+row.tool),80);\n"
    "  const li=document.createElement('li');if(changedSet&&changedSet.has(opKey))li.className='cc-op-flash';\n"
    "  const box=document.createElement('div');box.className='cc-op';box.dataset.status=opState(row.status);box.dataset.opId=opKey;\n"
    "  const isOpen=openOps.has(opKey);\n"
    "  const toggle=document.createElement('button');toggle.type='button';toggle.className='cc-op-toggle';toggle.setAttribute('aria-expanded',isOpen?'true':'false');\n"
    "  const ico=document.createElement('span');ico.className='cc-op-icon';ico.textContent=opIcon(row.status);ico.setAttribute('aria-hidden','true');\n"
    "  const nm=document.createElement('span');nm.className='cc-op-name';nm.textContent=clean(row.detail?.workflow,48)||label(clean(row.tool,80));nm.title=clean(row.tool,80);\n"
    "  const tl=row.timeline&&typeof row.timeline==='object'?row.timeline:{};\n"
    "  const cmdPreview=clean(tl.command||row.detail?.command_display||row.detail?.command_name,120);\n"
    "  const pathPreview=clean(tl.path||row.detail?.path||row.detail?.destination||row.detail?.cwd,120);\n"
    "  const hint=document.createElement('span');hint.className='cc-op-hint';hint.textContent=cmdPreview||pathPreview||clean(row.device,40);\n"
    "  const dur=document.createElement('span');dur.className='cc-op-dur';dur.textContent=fmtDur(row.duration_ms);\n"
    "  const chev=document.createElement('span');chev.className='cc-op-chev';chev.textContent=isOpen?'▴':'▾';chev.setAttribute('aria-hidden','true');\n"
    "  toggle.append(ico,nm,hint,dur,chev);box.append(toggle);\n"
    "  const body=document.createElement('div');body.className='cc-op-body';body.hidden=!isOpen;\n"
    "  toggle.addEventListener('click',()=>{const next=body.hidden;body.hidden=!next;toggle.setAttribute('aria-expanded',next?'true':'false');chev.textContent=next?'▴':'▾';if(next)openOps.add(opKey);else openOps.delete(opKey);queueSize();});\n"
    "  const meta=document.createElement('div');meta.className='cc-op-meta';\n"
    "  const parts=[statusWord(row.status)];\n"
    "  if(row.device&&row.device!=='Not retained')parts.push(clean(row.device,60));\n"
    "  const ec=Number.isInteger(tl.exit_code)?tl.exit_code:Number.isInteger(row.exit_code)?row.exit_code:null;\n"
    "  if(ec!==null)parts.push('exit '+ec);\n"
    "  if(Number.isFinite(row.duration_ms))parts.push(fmtDur(row.duration_ms));\n"
    "  meta.textContent=parts.join(' · ');body.append(meta);\n"
    "  if(cmdPreview||tl.stdout||tl.stderr){\n"
    "   const term=document.createElement('div');term.className='cc-op-term';term.dataset.termOpId=opKey;\n"
    "   const cmdCopy=cmdPreview&&cmdPreview!=='[hidden]'?cmdPreview:'';\n"
    "   const copyText=[cmdCopy,tl.stdout,tl.stderr].filter(Boolean).join('\\n');\n"
    "   if(copyText&&navigator.clipboard?.writeText){\n"
    "    const cp=document.createElement('button');cp.type='button';cp.className='cc-op-copy';cp.textContent='Copy';\n"
    "    cp.addEventListener('click',()=>{navigator.clipboard.writeText(copyText).then(()=>{cp.textContent='Copied';setTimeout(()=>{cp.textContent='Copy';},1200);}).catch(()=>{});});\n"
    "    term.append(cp);\n"
    "   }\n"
    "   if(cmdPreview){const c=document.createElement('div');c.className='cc-op-cmd';c.textContent='$ '+cmdPreview;term.append(c);}\n"
    "   if(tl.stdout){const p=document.createElement('pre');p.className='cc-op-out';p.textContent=clean(tl.stdout,4096);term.append(p);}\n"
    "   if(tl.stderr){const e=document.createElement('pre');e.className='cc-op-err';e.textContent='stderr:\\n'+clean(tl.stderr,2048);term.append(e);}\n"
    "   body.append(term);\n"
    "  }\n"
    "  const diffText=clean(tl.diff||row.detail?.verified_effect,240);\n"
    "  if(pathPreview||diffText){\n"
    "   const d=document.createElement('div');d.className='cc-op-diff';\n"
    "   d.textContent=[pathPreview,diffText].filter(Boolean).join('\\n');body.append(d);\n"
    "  }\n"
    "  if(tl.output_policy==='hidden'&&row.tool==='shell.exec'){\n"
    "   const n=document.createElement('div');n.className='cc-op-note';n.textContent='Sensitive command output withheld by privacy policy.';body.append(n);\n"
    "  }else if(row.detail?.note){\n"
    "   const n=document.createElement('div');n.className='cc-op-note';n.textContent=clean(row.detail.note,180);body.append(n);\n"
    "  }\n"
    "  const procId=clean(tl.managed_process_id||row.detail?.managed_process_id,64);\n"
    "  if(row.tool==='process.start'&&procId&&!tl.process_stopped&&task?.ended==null){\n"
    "   const stopBtn=document.createElement('button');stopBtn.type='button';stopBtn.className='cc-op-stop';\n"
    "   stopBtn.textContent=stoppingOps.has(procId)?'Stopping…':'⏹ Stop';stopBtn.disabled=stoppingOps.has(procId);\n"
    "   stopBtn.addEventListener('click',()=>stopManagedProcess(stopBtn,procId,clean(tl.device_id,80)));\n"
    "   body.append(stopBtn);\n"
    "  }\n"
    "  box.append(body);li.append(box);return li;\n"
    " }\n"
    " function render(events){\n"
    "  if(!task)return;\n"
    "  const total=Number.isInteger(task.total)?task.total:0,running=Number.isInteger(task.running)?task.running:0,failed=Number.isInteger(task.failed)?task.failed:0;\n"
    "  const last=clean(task.last_tool,80);\n"
    "  by('cc-task-expand').hidden=false;by('cc-task-expand').title='Show task details';\n"
    "  root.dataset.state=running?'running':failed?'error':(task.ended!=null||total)?'ok':'waiting';\n"
    "  by('cc-task-title').textContent=label(last);by('cc-task-title').title=last;by('cc-task-device').textContent=clean(task.device,80);\n"
    "  let summary=running?'Running · '+running+' active':task.ended!=null?(failed?'Task ended':'Completed'):'Ready';\n"
    "  summary+=' · '+total+' call'+(total===1?'':'s');if(failed)summary+=' · '+failed+' need review';\n"
    "  by('cc-task-summary').textContent=summary;\n"
    "  syncClock();\n"
    "  const rows=Array.isArray(events)?events.filter(x=>x&&typeof x.tool==='string'&&!['devices.list','devices.select','process.output','process.status','process.list'].includes(x.tool)).slice(0,30):[];\n"
    "  lastRowCount=rows.length;syncStepsLabel();\n"
    "  const list=by('cc-task-list');\n"
    "  const rowSigs=rows.map((r,idx)=>[clean(r.operation_id||r.id||('row-'+idx+'-'+r.tool),80),JSON.stringify([r.tool,r.status,r.device,r.duration_ms,r.detail?.path,r.detail?.command_display,r.detail?.command_name,r.detail?.verified_effect,r.timeline?.command,r.timeline?.stdout,r.timeline?.stderr,r.timeline?.diff,r.timeline?.process_stopped,task.ended!=null])]);\n"
    "  const signature=JSON.stringify(rowSigs);\n"
    "  if(signature!==lastRows){\n"
    "   const hadPrev=lastRows!=='';\n"
    "   const changedSet=new Set();\n"
    "   for(const [k,s] of rowSigs){if(hadPrev&&seenOpSigs.get(k)!==s)changedSet.add(k);seenOpSigs.set(k,s);}\n"
    "   lastRows=signature;\n"
    "   const scrolls=new Map();list.querySelectorAll('.cc-op-term[data-term-op-id]').forEach(el=>{if(el.scrollTop)scrolls.set(el.dataset.termOpId,el.scrollTop);});\n"
    "   const frag=document.createDocumentFragment();\n"
    "   rows.forEach((row,idx)=>frag.append(renderOpRow(row,idx,changedSet)));\n"
    "   list.replaceChildren(frag);\n"
    "   if(scrolls.size)list.querySelectorAll('.cc-op-term[data-term-op-id]').forEach(el=>{const y=scrolls.get(el.dataset.termOpId);if(y)el.scrollTop=y;});\n"
    "   by('cc-task-steps').hidden=rows.length===0;\n"
    "   if(hadPrev&&changedSet.size)flashUpdated();\n"
    "   queueSize();\n"
    "  }\n"
    "  imageOff();\n"
    "  by('cc-task-retry').hidden=true;saveSummary(events);\n"
    " }\n"
    " function failure(message){failures++;clearInterval(clockTimer);clockTimer=null;root.dataset.state=task?.failed?'error':'waiting';const detail=clean(message,140)||'Live updates paused';const sum=by('cc-task-summary');sum.textContent='Live updates paused';sum.title=detail;const rty=by('cc-task-retry');rty.textContent='Retry live updates';rty.title=detail;rty.hidden=false;by('cc-task-steps').hidden=false;imageOff();}\n"
    " async function call(name,args){\n"
    "  await window.__ccBridgeReady;\n"
    "  let deadline;let result;try{result=await Promise.race([window.__ccCallTool(name,args),new Promise((_,reject)=>{deadline=setTimeout(()=>reject(Error('viewer_timeout')),12000);})]);}finally{clearTimeout(deadline);}\n"
    "  const payload=data(result);\n"
    "  if(result?.isError||payload?.error){\n"
    "   let code=clean(payload?.error,80);\n"
    "   if(!code){try{code=clean(JSON.parse((normalized(result).content||[]).find(x=>x.type==='text')?.text||'{}').error,80);}catch(_){}}\n"
    "   throw Error(code||'viewer_unavailable');\n"
    "  }\n"
    "  return result;\n"
    " }\n"
    " async function poll(){\n"
    "  clearTimeout(timer);if(busy||!active()||!id||task?.ended!=null||failures>=3||quietPolls>=24)return;\n"
    "  busy=true;const current=generation;\n"
    "  try{\n"
    "   let result;\n"
    "   try{result=await call('activity.feed',{view:'conversation',session_ref:viewer,task_id:id,include_details:true,limit:30});}\n"
    "   catch(err){\n"
    "    if(/insufficient_scope|invalid_include_details/.test(err.message))result=await call('activity.feed',{view:'conversation',session_ref:viewer,task_id:id,include_details:false,limit:30});\n"
    "    else if(!renewed&&/invalid_session_view/.test(err.message)){\n"
    "     renewed=true;const fresh=data(await call('commandcore.viewer',{}));if(fresh.session_available!==true||typeof fresh.session_ref!=='string')throw err;\n"
    "     viewer=fresh.session_ref;if(window.__ccAcceptViewer)window.__ccAcceptViewer(fresh);\n"
    "     try{result=await call('activity.feed',{view:'conversation',session_ref:viewer,task_id:id,include_details:true,limit:30});}\n"
    "     catch(e2){if(/insufficient_scope|invalid_include_details/.test(e2.message))result=await call('activity.feed',{view:'conversation',session_ref:viewer,task_id:id,include_details:false,limit:30});else throw e2;}\n"
    "    }else throw err;\n"
    "   }\n"
    "   if(current!==generation||!active())return;\n"
    "   const p=data(result);if(!p.task||p.task.id!==id)throw Error('invalid_task_view');\n"
    "   quietPolls=task&&task.total===p.task.total&&!p.task.running?quietPolls+1:0;\n"
    "   task=p.task;failures=0;renewed=false;render(p.events||[]);\n"
    "   if(quietPolls>=24&&task.ended==null){by('cc-task-retry').textContent='Resume live updates';by('cc-task-retry').hidden=false;by('cc-task-steps').hidden=false;}\n"
    "  }catch(err){if(current===generation&&active()){\n"
    "   if(err.message==='invalid_task_view'){archived();}\n"
    "   else failure(err.message==='invalid_session_view'?'Task connection expired. Reconnect to verify this chat.':'Task connection unavailable. Reconnect to try again.');\n"
    "  }}\n"
    "  finally{busy=false;schedule(failures?Math.min(15000,2500*2**failures):quietPolls>15?10000:quietPolls>5?4000:1500);}\n"
    " }\n"
    " by('cc-task-expand').addEventListener('click',()=>{generation++;clearTimeout(timer);clearInterval(clockTimer);clockTimer=null;document.body.dataset.ccTaskCompact='false';document.body.dataset.ccOperationCompact='false';document.body.dataset.ccMinimized='false';by('activity-tab')?.click();queueSize();});\n"
    " const back=document.createElement('button');back.id='cc-task-back';back.type='button';back.textContent='↙';back.setAttribute('aria-label','Back to live task');document.querySelector('header').append(back);\n"
    " function collapse(forceClose=false){\n"
    "  if(document.body.dataset.ccTaskCompact!=='true'){generation++;clearTimeout(timer);}\n"
    "  document.body.dataset.ccTaskCompact='true';document.body.dataset.ccOperationCompact='true';document.body.dataset.ccMinimized='false';\n"
    "  if(forceClose||!userToggledSteps)by('cc-task-steps').open=false;\n"
    "  syncStepsLabel();imageOff();\n"
    "  const minimize=by('cc-minimize');if(minimize){minimize.textContent='Minimize';minimize.setAttribute('aria-expanded','true');minimize.setAttribute('aria-label','Minimize CommandCore workspace');}\n"
    "  syncClock();poll();queueSize();\n"
    " }\n"
    " by('cc-task-steps').addEventListener('toggle',()=>{userToggledSteps=true;syncStepsLabel();queueSize();});\n"
    " back.addEventListener('click',()=>collapse(true));\n"
    " by('cc-minimize')?.addEventListener('click',()=>collapse(true));\n"
    " by('cc-task-retry').addEventListener('click',()=>{failures=0;quietPolls=0;renewed=false;by('cc-task-retry').hidden=true;syncClock();poll();});\n"
    " window.addEventListener('message',e=>{if(e.source!==window.parent||!e.data)return;if(e.data.method==='ui/notifications/tool-result')accept(e.data.params);if(e.data.result?.hostContext)applyTheme(e.data.result.hostContext);if(e.data.method==='ui/notifications/host-context-changed')applyTheme(e.data.params);});\n"
    " window.addEventListener('openai:set_globals',e=>{const g=e.detail?.globals||{};if(g.theme)applyTheme({theme:g.theme});if(g.toolResponseMetadata)accept(g.toolResponseMetadata);if(g.toolOutput)accept(g.toolOutput);});\n"
    " window.addEventListener('pagehide',()=>{generation++;clearTimeout(timer);clearInterval(clockTimer);clockTimer=null;imageOff();});\n"
    " window.addEventListener('pageshow',e=>{if(e.persisted)collapse();else if(active()){syncClock();poll();}});\n"
    " document.addEventListener('visibilitychange',()=>{generation++;clearTimeout(timer);clearInterval(clockTimer);clockTimer=null;if(!document.hidden){syncClock();poll();queueSize();}else imageOff();});\n"
    " let sizeReady=false,lastHeight=-1,sizeFrame=0;\n"
    " function reportSize(){\n"
    "  sizeFrame=0;if(!sizeReady||document.hidden||window.__ccWorkspaceSuspended)return;\n"
    "  const height=Math.max(1,Math.ceil(document.body.getBoundingClientRect().height));\n"
    "  if(height===lastHeight)return;lastHeight=height;\n"
    "  let reported=false;\n"
    "  try{if(typeof window.openai?.notifyIntrinsicHeight==='function'){window.openai.notifyIntrinsicHeight(height);reported=true;}}catch(_){}\n"
    "  if(!reported)window.parent.postMessage({jsonrpc:'2.0',method:'ui/notifications/size-changed',params:{height}},'*');\n"
    " }\n"
    " function queueSize(){if(!sizeFrame)sizeFrame=requestAnimationFrame(reportSize);}\n"
    " new ResizeObserver(queueSize).observe(document.body);\n"
    " Promise.resolve(window.__ccBridgeReady).then(()=>{sizeReady=true;collapse();}).catch(()=>{});\n"
    " window.addEventListener('pageshow',()=>{lastHeight=-1;queueSize();});\n"
    " window.addEventListener('resize',()=>{lastHeight=-1;queueSize();});\n"
    " document.addEventListener('visibilitychange',()=>{lastHeight=-1;queueSize();});\n"
    " window.addEventListener('message',e=>{if(e.source===window.parent&&e.data?.method==='ui/notifications/host-context-changed'){lastHeight=-1;queueSize();}});\n"
    " accept(window.openai?.toolResponseMetadata||{});accept(window.openai?.toolOutput||{});\n"
    " setTimeout(()=>{if(!id){root.dataset.state='error';by('cc-task-summary').textContent='Task details unavailable in this view. No command was rerun.';}},5000);\n"
    "})();\n"
    "</script>"
)


def _task_html(html: str) -> str:
    html = html.replace(
        'appCapabilities:{availableDisplayModes:["inline","fullscreen"]}',
        'appCapabilities:{availableDisplayModes:["inline"]}',
    )
    html = html.replace(
        "bounds.left-area.left+(bounds.width-width)/2+cursor.x*scale",
        "bounds.left-area.left+stage.scrollLeft+(bounds.width-width)/2+cursor.x*scale",
    ).replace(
        "bounds.top-area.top+(bounds.height-height)/2+cursor.y*scale",
        "bounds.top-area.top+stage.scrollTop+(bounds.height-height)/2+cursor.y*scale",
    )
    return (
        html.replace(
            "</head>",
            TASK_STYLE + "</head>",
            1,
        )
        .replace(
            "<body>",
            '<body data-cc-task-compact="true" data-cc-operation-compact="true">'
            + TASK_BODY,
            1,
        )
        .replace(
            "</body>",
            TASK_RUNTIME + "</body>",
            1,
        )
    )


class _TrackedResult(dict):
    """Request-local marker for a step already recorded in a verified task."""


class MCPHandler:
    def __init__(
        self,
        tools: ToolService,
        metrics: Metrics,
        server_version: str,
        scope_challenge: Callable[[str], str] | None = None,
        definitions: list[dict[str, Any]] | None = None,
        name: str = "commandcore",
        icons: list[dict[str, Any]] | None = None,
        owner_job_mcp: OwnerJobMCP | None = None,
    ):
        self.owner_job_mcp = owner_job_mcp
        self.tools = tools
        self.metrics = metrics
        self.server_version = server_version
        self.scope_challenge = scope_challenge
        raw_definitions = TOOL_DEFINITIONS if definitions is None else definitions
        # Single-step device-inspection tools display the Activity workspace directly
        # in MCP Apps hosts. Keep multi-step control tools data-only to avoid
        # remounting a large widget for every operation in a workflow.
        self.ui_specs = {
            # Full dashboards are separate from inline task progress.
            "activity.watch": (
                ACTIVITY_UI_URI,
                ACTIVITY_UI_MIME,
                "commandcore-widget.html",
                "CommandCore Live Activity",
            ),
            "commandcore.watch": (
                COMMANDCORE_UI_URI,
                COMMANDCORE_UI_MIME,
                "commandcore-widget.html",
                "CommandCore Live Views",
            ),
        }
        self.definitions = []
        self.ui_resources = {}
        # Explicit user-facing tool calls get small, read-only receipts; the
        # specialized Activity, timeline, shell, and task viewers retain their own UIs.
        # High-frequency polling stays data-only to avoid mounting extra cards.
        self.ui_specs["commandcore.watch"] = (
            TASK_UI_URI,
            COMMANDCORE_UI_MIME,
            "commandcore-widget.html",
            "CommandCore live task",
        )
        self.ui_specs["commandcore.workspace"] = (
            WORKSPACE_UI_URI,
            COMMANDCORE_UI_MIME,
            "commandcore-widget.html",
            "CommandCore workspace",
        )
        self.ui_specs["execution.timeline.watch"] = (
            TIMELINE_UI_URI,
            COMMANDCORE_UI_MIME,
            "live-execution-v02.html",
            "CommandCore live execution timeline",
        )
        self.ui_specs["shell.exec"] = (
            SHELL_UI_URI,
            COMMANDCORE_UI_MIME,
            "shell-compact-v27.html",
            "CommandCore shell terminal",
        )
        # Isolated per-operation receipts; preserve specialized viewer resources.
        for tool in RECEIPT_TOOLS:
            self.ui_specs.setdefault(
                tool,
                (
                    RECEIPT_UI_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt.html",
                    "CommandCore operation receipt",
                ),
            )
        raw_definitions = [dict(x) for x in raw_definitions]
        if owner_job_mcp is not None:
            raw_definitions.extend(APPROVAL_DEFINITIONS)
            for approval_name in APPROVAL_TOOL_NAMES:
                self.ui_specs[approval_name] = (
                    APPROVAL_UI_URI,
                    COMMANDCORE_UI_MIME,
                    "owner-approval-card.html",
                    "CommandCore one-time administrator approval",
                )
        original_watch = next(
            (x for x in raw_definitions if x["name"] == "commandcore.watch"), None
        )
        if original_watch:
            raw_definitions += [
                dict(
                    original_watch,
                    name="commandcore.workspace",
                    title="Open CommandCore Workspace",
                    description="Open the full CommandCore device and Activity workspace when the user explicitly requests it.",
                ),
                dict(
                    original_watch,
                    name="commandcore.viewer",
                    title="Refresh CommandCore Viewer",
                    description="Renew this widget's verified conversation viewer; no new task or UI is opened.",
                    _meta={
                        "ui": {"visibility": ["app"]},
                        "openai/widgetAccessible": True,
                    },
                ),
                {
                    "name": "commandcore.finish",
                    "description": "After finishing a task, close its live UI tracking once. Does not stop or resume device commands. Pass task_id from commandcore.watch. Never finish while calls are outstanding.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "task_id": {
                                "type": "string",
                                "minLength": 36,
                                "maxLength": 36,
                            }
                        },
                        "required": ["task_id"],
                        "additionalProperties": False,
                    },
                    "securitySchemes": original_watch.get("securitySchemes", []),
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                },
            ]
        if not hasattr(tools, "_ui_tasks"):
            tools._ui_tasks = UITaskLedger()
        self.tasks = tools._ui_tasks
        self.tasks.bind_activity(getattr(tools, "live_activity", None))
        watch_first = (
            "For multi-step device work, open commandcore.watch once before the first action "
            "unless the user wants no UI. Keep its task_id for commandcore.finish after all actions return. "
            "For a single command, call shell.exec directly. Never retry a timed-out write automatically."
        )
        for source in raw_definitions:
            entry = json.loads(json.dumps(source))
            tool_name = entry["name"]
            if tool_name == "commandcore.watch":
                entry["description"] = (
                    "Live progress for one task in this conversation. " + watch_first
                )
            elif tool_name == "activity.watch":
                entry["description"] = (
                    "Open the expanded activity dashboard when explicitly requested. "
                    "Use commandcore.watch for ordinary multi-step progress."
                )
            elif tool_name in {"shell.exec", "devices.select"}:
                entry["description"] += " " + watch_first
            if name == "commandcore" and tool_name in {
                "devices.list",
                "devices.select",
                "system.metrics",
                "shell.exec",
                "commandcore.watch",
            }:
                entry["description"] += (
                    " Legacy endpoint /mcp. For new ChatGPT conversations prefer "
                    "the canonical CommandCore /mcp/core connection."
                )
            entry.setdefault("_meta", {}).setdefault("ui", {}).setdefault(
                "visibility", ["model", "app"]
            )
            entry["_meta"]["openai/widgetAccessible"] = True
            # Aliases must not inherit another tool's display labels.
            annotations = entry.get("annotations", {})
            title = entry.get("title")
            if title and annotations.get("title") not in (None, title):
                annotations["title"] = title
                entry["_meta"]["openai/toolInvocation/invoking"] = f"{title}…"[:64]
                entry["_meta"]["openai/toolInvocation/invoked"] = f"{title}: complete"[
                    :64
                ]
            if tool_name == "activity.feed":
                entry["inputSchema"]["properties"]["task_id"] = {
                    "type": "string",
                    "minLength": 36,
                    "maxLength": 36,
                    "description": "Verified task boundary issued by commandcore.watch; never an account-wide lookup.",
                }
            spec = self.ui_specs.get(entry["name"])
            if spec:
                uri, mime, asset, title = spec
                meta = dict(entry.get("_meta") or {})
                meta["ui"] = {"resourceUri": uri, "visibility": ["model", "app"]}
                # Backward compatibility for existing MCP Apps hosts that
                # still index the deprecated flat resource pointer.
                meta["ui/resourceUri"] = uri
                meta["openai/outputTemplate"] = uri
                meta["openai/widgetAccessible"] = True
                entry["_meta"] = meta
                self.ui_resources[uri] = spec
            self.definitions.append(entry)
        if TIMELINE_UI_URI in self.ui_resources:
            old_timeline = "ui://commandcore/live-execution-v01-20261024.html"
            self.ui_resources[old_timeline] = (
                old_timeline,
                COMMANDCORE_UI_MIME,
                "live-execution-v02.html",
                "Saved timeline",
            )
        if "shell.exec" in {x["name"] for x in self.definitions}:
            v30 = "ui://commandcore/shell-compact-v30-20261219.html"
            self.ui_resources[v30] = (
                v30,
                COMMANDCORE_UI_MIME,
                "shell-compact-v27.html",
                "Previous terminal receipt",
            )
            v29 = "ui://commandcore/shell-compact-v29-20261219.html"
            self.ui_resources[v29] = (
                v29,
                COMMANDCORE_UI_MIME,
                "shell-compact-v27.html",
                "Previous terminal receipt",
            )
            v28 = "ui://commandcore/shell-compact-v28-20261219.html"
            self.ui_resources[v28] = (
                v28,
                COMMANDCORE_UI_MIME,
                "shell-compact-v27.html",
                "Previous terminal receipt",
            )
            v27 = "ui://commandcore/shell-compact-v27-20261219.html"
            self.ui_resources[v27] = (
                v27,
                COMMANDCORE_UI_MIME,
                "shell-compact-v27.html",
                "Previous terminal receipt",
            )
            v26 = "ui://commandcore/shell-compact-v26-20261113.html"
            self.ui_resources[v26] = (
                v26,
                COMMANDCORE_UI_MIME,
                "shell-compact-v26.html",
                "Previous terminal receipt",
            )
            old_shell_uri = "ui://commandcore/shell-compact-v25-20261112.html"
            self.ui_resources.setdefault(
                old_shell_uri,
                (
                    old_shell_uri,
                    COMMANDCORE_UI_MIME,
                    "shell-compact-v25.html",
                    "Previous terminal receipt",
                ),
            )
        if self.ui_resources:
            for uri, (mime, asset, title) in LEGACY_UI_RESOURCES.items():
                # Only register resource types present in this instance's
                # advertised tool set.
                current_tool = (
                    "activity.watch" if "activity-view" in uri else "commandcore.watch"
                )
                if any(tool["name"] == current_tool for tool in self.definitions):
                    self.ui_resources.setdefault(uri, (uri, mime, asset, title))
        # The former receipt URL is immutable and remains readable for
        # historical tool calls; do not reload or re-run the operation.
        if any(tool["name"] in RECEIPT_TOOLS for tool in self.definitions):
            self.ui_resources.setdefault(
                RECEIPT_V1_URI,
                (
                    RECEIPT_V1_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt-v1.html",
                    "Previous operation receipt",
                ),
            )
        if any(tool["name"] in RECEIPT_TOOLS for tool in self.definitions):
            self.ui_resources.setdefault(
                RECEIPT_V2_URI,
                (
                    RECEIPT_V2_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt-v2.html",
                    "Previous operation receipt v2",
                ),
            )
            self.ui_resources.setdefault(
                RECEIPT_V3_URI,
                (
                    RECEIPT_V3_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt.html",
                    "Previous operation receipt v3",
                ),
            )
            self.ui_resources.setdefault(
                RECEIPT_V4_URI,
                (
                    RECEIPT_V4_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt.html",
                    "Previous operation receipt v4",
                ),
            )
            self.ui_resources.setdefault(
                RECEIPT_V5_URI,
                (
                    RECEIPT_V5_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt.html",
                    "Previous operation receipt v5",
                ),
            )
            self.ui_resources.setdefault(
                RECEIPT_V6_URI,
                (
                    RECEIPT_V6_URI,
                    COMMANDCORE_UI_MIME,
                    "operation-receipt.html",
                    "Previous operation receipt v6",
                ),
            )
        self.activity_widget_available = any(
            tool["name"] == "activity.watch" for tool in self.definitions
        )
        self.name = name
        self.icons = icons

    def _can_request_approval(self, principal):
        return self.owner_job_mcp is not None and self.owner_job_mcp.authorized(
            principal
        )

    def _visible_definitions(self, principal):
        eligible = self._can_request_approval(principal)
        return [
            tool
            for tool in self.definitions
            if tool["name"] not in APPROVAL_TOOL_NAMES or eligible
        ]

    async def handle(self, request: Request, principal: Principal) -> JSONResponse:
        self.metrics.inc("commandcore_mcp_requests_total")
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - fail-closed boundary or best-effort cleanup
            self.metrics.inc("commandcore_mcp_errors_total")
            return _rpc_error(None, -32700, "Parse error")
        if (
            not isinstance(body, dict)
            or body.get("jsonrpc") != "2.0"
            or not isinstance(body.get("method"), str)
        ):
            self.metrics.inc("commandcore_mcp_errors_total")
            return _rpc_error(
                body.get("id") if isinstance(body, dict) else None,
                -32600,
                "Invalid Request",
            )

        method = body["method"]
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        req_id = body.get("id")
        version_header = request.headers.get("mcp-protocol-version")
        modern = version_header == MODERN_PROTOCOL or method == "server/discover"
        record_ui_resource_request(
            method=method,
            uri=params.get("uri"),
            assets=self.ui_resources,
            resolve_asset=web_asset,
            modern=modern,
            method_header_matches=request.headers.get("mcp-method") in (None, method),
        )
        if modern:
            if method in {"resources/list", "resources/read"}:
                # Backported from verified canonical production UI fix.
                # UI resources are read-only and require a valid Principal
                # from the authenticated MCP entry point. Some clients omit
                # the modern Mcp-Method/_meta headers for resource fetches.
                # Reject supplied headers if they disagree with the request.
                method_header = request.headers.get("mcp-method")
                supplied_meta = params.get("_meta")
                if (
                    version_header != MODERN_PROTOCOL
                    or (method_header and method_header != method)
                    or (
                        isinstance(supplied_meta, dict)
                        and supplied_meta.get(
                            "io.modelcontextprotocol/protocolVersion",
                            MODERN_PROTOCOL,
                        )
                        != MODERN_PROTOCOL
                    )
                ):
                    self.metrics.inc("commandcore_mcp_errors_total")
                    return _rpc_error(req_id, -32020, "Invalid UI resource request")
            else:
                ok, error = _validate_modern(request, body)
                if not ok:
                    self.metrics.inc("commandcore_mcp_errors_total")
                    assert error is not None
                    return error

        if method == "server/discover":
            result = {
                "supportedVersions": [MODERN_PROTOCOL],
                "capabilities": {
                    "tools": {},
                    **({"resources": {}} if self.ui_resources else {}),
                },
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": self.name,
                        "version": self.server_version,
                        **({"icons": self.icons} if self.icons else {}),
                    }
                },
                "instructions": (
                    "CommandCore controls enrolled computers. Call devices.list, then devices.select. "
                    "Reuse the returned selection_id in subsequent device tools. Explicit device_id overrides selection_id. "
                    "For multi-step device work, open commandcore.watch once before the first action unless the user wants no UI. "
                    "Call shell.exec directly for individual operations. "
                    "If a task is opened, use its task_id with commandcore.finish once after the last action returns. "
                    "Open commandcore.workspace only for an explicitly requested full workspace. "
                    "Non-UI MCP clients can call device tools directly; CommandCore tracks operations automatically. "
                    "Tool success is not visual UI acceptance."
                ),
            }
            return _rpc_result(
                req_id,
                _with_server_info(
                    _modernize(method, result),
                    self.server_version,
                    self.name,
                    self.icons,
                ),
            )

        if method == "initialize":
            requested = str(params.get("protocolVersion", "2025-11-25"))
            selected = requested if requested in LEGACY_PROTOCOLS else "2025-11-25"
            response = _rpc_result(
                req_id,
                {
                    "protocolVersion": selected,
                    "capabilities": {
                        "tools": {},
                        **({"resources": {}} if self.ui_resources else {}),
                    },
                    "serverInfo": {
                        "name": self.name,
                        "version": self.server_version,
                        **(
                            {"icons": self.icons}
                            if self.icons and selected == "2025-11-25"
                            else {}
                        ),
                    },
                    "instructions": (
                        "Use devices.select and pass selection_id to device tools. "
                        "For multi-step device work, open commandcore.watch once before the first action unless the user wants no UI. "
                        "Call shell.exec directly for individual operations. "
                        "If a task is opened, use its task_id with commandcore.finish once at the end. "
                        "Use commandcore.workspace for an explicitly requested full workspace. "
                        "Non-UI MCP clients can call device tools directly; CommandCore tracks operations automatically."
                    ),
                },
            )
            headers = getattr(request, "headers", None) or {}
            session_id = _valid_session_header(
                headers.get("mcp-session-id") or headers.get("Mcp-Session-Id")
            ) or str(uuid.uuid4())
            response.headers["Mcp-Session-Id"] = session_id
            return response

        if method == "notifications/initialized":
            return JSONResponse({}, status_code=202)

        if method == "resources/list":
            if not self.ui_resources:
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_error(req_id, -32601, "Resources unavailable")
            active_uris = {spec[0] for spec in self.ui_specs.values()}
            result = {
                "resources": [
                    {
                        "uri": uri,
                        "name": spec[3],
                        "mimeType": spec[1],
                        "_meta": {
                            **(
                                {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 112,
                                }
                                if uri in TASK_UI_URIS
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 92,
                                }
                                if uri
                                in {
                                    SHELL_UI_URI,
                                    "ui://commandcore/shell-compact-v29-20261219.html",
                                    "ui://commandcore/shell-compact-v28-20261219.html",
                                    "ui://commandcore/shell-compact-v27-20261219.html",
                                    RECEIPT_UI_URI,
                                    RECEIPT_V1_URI,
                                    RECEIPT_V2_URI,
                                    RECEIPT_V3_URI,
                                    RECEIPT_V4_URI,
                                    RECEIPT_V5_URI,
                                }
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 520,
                                }
                                if uri == TIMELINE_UI_URI
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 230,
                                }
                                if uri == APPROVAL_UI_URI
                                else {}
                            ),
                            "ui": {
                                "prefersBorder": True,
                                "csp": {"connectDomains": [], "resourceDomains": []},
                            },
                            **(
                                {
                                    "openai/ui": {
                                        "availableDisplayModes": ["inline"],
                                        "preferredDisplayMode": "inline",
                                    }
                                }
                                if uri
                                in {
                                    TIMELINE_UI_URI,
                                    RECEIPT_UI_URI,
                                    RECEIPT_V1_URI,
                                    RECEIPT_V2_URI,
                                    RECEIPT_V3_URI,
                                    RECEIPT_V4_URI,
                                    RECEIPT_V5_URI,
                                    SHELL_UI_URI,
                                    "ui://commandcore/shell-compact-v29-20261219.html",
                                    "ui://commandcore/shell-compact-v28-20261219.html",
                                    "ui://commandcore/shell-compact-v27-20261219.html",
                                    "ui://commandcore/shell-compact-v26-20261113.html",
                                    "ui://commandcore/shell-compact-v25-20261112.html",
                                }
                                else {}
                            ),
                        },
                    }
                    for uri, spec in self.ui_resources.items()
                    if uri in active_uris
                    and (
                        uri != APPROVAL_UI_URI or self._can_request_approval(principal)
                    )
                ]
            }
            return _rpc_result(req_id, _modernize(method, result) if modern else result)

        if method == "resources/read":
            if not self.ui_resources:
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_error(req_id, -32601, "Resources unavailable")
            uri_input = params.get("uri")
            if not isinstance(uri_input, str):
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_error(req_id, -32602, "resources/read requires params.uri")
            spec = self.ui_resources.get(uri_input)
            if spec is None or (
                uri_input == APPROVAL_UI_URI
                and not self._can_request_approval(principal)
            ):
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_error(req_id, -32002, "Unknown UI resource")
            uri, mime, asset, _title = spec
            result = {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": mime,
                        "text": _task_html(web_asset(asset).read_text(encoding="utf-8"))
                        if uri in TASK_UI_URIS
                        else _operation_html(
                            web_asset(asset).read_text(encoding="utf-8")
                        )
                        if uri in OPERATION_UI_URIS
                        else self.owner_job_mcp.render_card(
                            web_asset(asset).read_text(encoding="utf-8")
                        )
                        if uri == APPROVAL_UI_URI and self.owner_job_mcp is not None
                        else web_asset(asset).read_text(encoding="utf-8"),
                        "_meta": {
                            **(
                                {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 112,
                                }
                                if uri in TASK_UI_URIS
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 92,
                                }
                                if uri
                                in {
                                    SHELL_UI_URI,
                                    "ui://commandcore/shell-compact-v29-20261219.html",
                                    "ui://commandcore/shell-compact-v28-20261219.html",
                                    "ui://commandcore/shell-compact-v27-20261219.html",
                                    RECEIPT_UI_URI,
                                    RECEIPT_V1_URI,
                                    RECEIPT_V2_URI,
                                    RECEIPT_V3_URI,
                                    RECEIPT_V4_URI,
                                    RECEIPT_V5_URI,
                                }
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 520,
                                }
                                if uri == TIMELINE_UI_URI
                                else {
                                    "openai/widgetMinFrameHeight": 1,
                                    "openai/widgetHeightHint": 230,
                                }
                                if uri == APPROVAL_UI_URI
                                else {}
                            ),
                            "ui": {
                                "prefersBorder": True,
                                "csp": {"connectDomains": [], "resourceDomains": []},
                            },
                            "openai/ui": (
                                {
                                    "availableDisplayModes": ["inline"],
                                    "preferredDisplayMode": "inline",
                                }
                                if uri
                                in {
                                    TIMELINE_UI_URI,
                                    RECEIPT_UI_URI,
                                    RECEIPT_V1_URI,
                                    RECEIPT_V2_URI,
                                    RECEIPT_V3_URI,
                                    RECEIPT_V4_URI,
                                    RECEIPT_V5_URI,
                                    SHELL_UI_URI,
                                    "ui://commandcore/shell-compact-v29-20261219.html",
                                    "ui://commandcore/shell-compact-v28-20261219.html",
                                    "ui://commandcore/shell-compact-v27-20261219.html",
                                    "ui://commandcore/shell-compact-v26-20261113.html",
                                    "ui://commandcore/shell-compact-v25-20261112.html",
                                }
                                else {
                                    "availableDisplayModes": ["inline"]
                                    if uri in TASK_UI_URIS
                                    else ["inline", "fullscreen"]
                                }
                            ),
                        },
                    }
                ]
            }
            if modern:
                result["ttlMs"] = 0
                result["cacheScope"] = "private"
            return _rpc_result(req_id, _modernize(method, result) if modern else result)

        if method == "tools/list":
            result = {"tools": self._visible_definitions(principal)}
            return _rpc_result(
                req_id,
                _with_server_info(
                    _modernize(method, result),
                    self.server_version,
                    self.name,
                    self.icons,
                )
                if modern
                else result,
            )

        if method == "tools/call":
            name = params.get("name")
            args = (
                params.get("arguments")
                if isinstance(params.get("arguments"), dict)
                else {}
            )
            if not isinstance(name, str):
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_error(req_id, -32602, "tools/call requires params.name")
            if name not in {
                tool["name"] for tool in self._visible_definitions(principal)
            }:
                self.metrics.inc("commandcore_mcp_errors_total")
                return _rpc_result(
                    req_id,
                    _tool_error(
                        "unknown_tool", "Tool unavailable on this MCP surface", modern
                    ),
                )
            call_meta = (
                params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            )
            host_session = _extract_host_session(request, call_meta)
            use_http_403_step_up = (
                principal.auth_kind == "oauth2"
                and self.scope_challenge is not None
                and _uses_http_scope_challenge(version_header, modern, call_meta)
            )
            if use_http_403_step_up:
                from .auth import STANDARD_SCOPE, scope_allows

                granted_scopes = getattr(principal, "scopes", frozenset())
                required = (
                    STANDARD_SCOPE
                    if name in APPROVAL_TOOL_NAMES
                    else self.tools._required_scope(name)
                )
                if (
                    name == "activity.feed"
                    and bool(args.get("include_details"))
                    and not scope_allows(granted_scopes, STANDARD_SCOPE)
                ):
                    required = STANDARD_SCOPE
                if not scope_allows(granted_scopes, required):
                    challenge = self.scope_challenge(
                        _step_up_scope_string(granted_scopes, required)
                    )
                    if challenge:
                        self.metrics.inc("commandcore_mcp_errors_total")
                        response = _rpc_error(
                            req_id,
                            -32003,
                            f"{name} requires OAuth scope {required}",
                            {
                                "error": "insufficient_scope",
                                "required_scope": required,
                            },
                            status_code=403,
                        )
                        response.headers["WWW-Authenticate"] = challenge
                        return response
            progress_token = (
                (params.get("_meta") or {}).get("progressToken")
                if isinstance(params.get("_meta"), dict)
                else None
            )
            if "text/event-stream" in request.headers.get("accept", "") and isinstance(
                progress_token, (str, int)
            ):
                return self._stream_call(
                    principal,
                    name,
                    args,
                    req_id,
                    modern,
                    progress_token,
                    host_session=host_session,
                )
            try:
                payload = await self._call_tools(principal, name, args, host_session)
                result = self._present_result(name, payload, modern)
                return _rpc_result(
                    req_id,
                    _with_server_info(
                        result, self.server_version, self.name, self.icons
                    )
                    if modern
                    else result,
                )
            except ToolError as exc:
                self.metrics.inc("commandcore_mcp_errors_total")
                result = _tool_error(exc.code, exc.message, modern)
                if name in OPERATION_TOOLS:
                    result["_meta"] = {
                        "commandcore/operation": {
                            "tool": name,
                            "kind": "activity",
                            "status": "error",
                        }
                    }
                if (
                    exc.code == "insufficient_scope"
                    and principal.auth_kind == "oauth2"
                    and self.scope_challenge is not None
                    and any(tool["name"] == name for tool in TOOL_DEFINITIONS)
                ):
                    required = (
                        STANDARD_SCOPE
                        if name in APPROVAL_TOOL_NAMES
                        else self.tools._required_scope(name)
                    )
                    # Preserve operation receipts and other tool metadata when
                    # asking MCP clients to request a narrower missing scope.
                    result.setdefault("_meta", {})["mcp/www_authenticate"] = [
                        self.scope_challenge(
                            _step_up_scope_string(
                                getattr(principal, "scopes", frozenset()), required
                            )
                        )
                    ]
                if name in RECEIPT_TOOLS:
                    meta = dict(result.get("_meta") or {})
                    meta.update(
                        {
                            "ui": {"resourceUri": RECEIPT_UI_URI},
                            "ui/resourceUri": RECEIPT_UI_URI,
                            "openai/outputTemplate": RECEIPT_UI_URI,
                            "commandcore/receipt": _cc_receipt(
                                name, {"status": "error"}
                            ),
                        }
                    )
                    result["_meta"] = meta
                    if isinstance(result.get("structuredContent"), dict):
                        result["structuredContent"]["_ui_receipt"] = _cc_receipt(
                            name, {"status": "error"}
                        )
                return _rpc_result(
                    req_id,
                    _with_server_info(
                        result, self.server_version, self.name, self.icons
                    )
                    if modern
                    else result,
                )

        self.metrics.inc("commandcore_mcp_errors_total")
        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    def _present_result(self, name, payload, modern):
        # Both streaming and JSON transports use the same presentation policy.
        # Never infer task membership from arguments or device-provided JSON.
        tracked = isinstance(payload, _TrackedResult)
        spec = self.ui_specs.get(name)
        if name in {"commandcore.watch", "commandcore.workspace", "activity.watch"}:
            payload = dict(
                payload,
                ui_build=TASK_UI_BUILD,
                ui_resource_uri=spec[0] if spec else None,
            )
        if name in RECEIPT_TOOLS:
            payload = dict(payload, _ui_receipt=_cc_receipt(name, payload))
        result = _tool_result(payload, modern)
        if name in APPROVAL_TOOL_NAMES and isinstance(payload.get("message"), str):
            # Text-only MCP hosts get the same safe pending/status and review link.
            result["content"] = [{"type": "text", "text": payload["message"]}]
        # A host may still render the tool descriptor, so retain a bounded
        # standalone fallback. Do not request another view for a tracked step.
        if not tracked and spec and spec[0] in self.ui_resources:
            meta = result.setdefault("_meta", {})
            meta["ui"] = {"resourceUri": spec[0]}
            meta["ui/resourceUri"] = spec[0]
            meta["openai/outputTemplate"] = spec[0]
            if name in RECEIPT_TOOLS:
                meta["commandcore/receipt"] = payload["_ui_receipt"]
        return result

    def _resolve_session_tag(self, principal, host_session):
        resolve_tag = getattr(self.tools.live_activity, "resolve_session_tag", None)
        if callable(resolve_tag):
            return resolve_tag(principal, host_session)
        return self.tools.live_activity.session_tag(host_session)

    def _task_context(self, principal, args, host_session):
        from .auth import READ_SCOPE, scope_allows

        if not (
            principal.auth_kind == "oauth2"
            and principal.issuer
            and principal.client_id not in {"", "unknown", "oauth-client"}
            and scope_allows(principal.scopes, READ_SCOPE)
        ):
            raise ToolError(
                "invalid_task_view", "Verified conversation context required"
            )
        explicit_host_tag = self.tools.live_activity.session_tag(host_session)
        if "session_ref" in args:
            tag = (
                self.tools.live_activity.resolve_viewer(principal, args["session_ref"])
                if isinstance(args["session_ref"], str)
                else None
            )
        else:
            tag = self._resolve_session_tag(principal, host_session)
        if explicit_host_tag and tag and explicit_host_tag != tag:
            raise ToolError(
                "invalid_task_view", "Task unavailable in this conversation"
            )
        if not tag:
            raise ToolError(
                "invalid_session_view", "Verified conversation context required"
            )
        return self.tasks.owner(principal), tag

    @staticmethod
    def _task_store(method, *args):
        import sqlite3

        try:
            return method(*args)
        except (OSError, sqlite3.Error):
            raise ToolError(
                "task_tracking_unavailable",
                "Task tracking is unavailable; no new device command was started",
            )

    def _record_task_call(self, call, status, device=""):
        import sqlite3

        try:
            self.tasks.end_call(call, status, device)
            return True
        except (OSError, sqlite3.Error):
            # Never erase an actual device result or encourage duplicate writes
            # because the auxiliary UI summary could not be updated.
            return False

    async def _call_tools(self, principal, name, args, host_session):
        if name in APPROVAL_TOOL_NAMES:
            if not self._can_request_approval(principal):
                raise ToolError("unknown_tool", "Tool unavailable on this MCP surface")
            return await self.owner_job_mcp.call(principal, name, args)
        if name == "commandcore.finish":
            owner, tag = self._task_context(principal, args, host_session)
            return {
                "task": self._task_store(
                    self.tasks.finish, owner, tag, args.get("task_id")
                ),
                "state": "task_closed",
                "mode": "read_only",
            }
        task_row = None
        if name == "activity.feed" and "task_id" in args:
            owner, tag = self._task_context(principal, args, host_session)
            task_row = self._task_store(self.tasks.get, owner, tag, args["task_id"])
            args = {key: value for key, value in args.items() if key != "task_id"}
            if args.get("view", "conversation") != "conversation":
                raise ToolError(
                    "invalid_task_view", "Task activity requires conversation scope"
                )
            args = dict(args, view="conversation", limit=50)
        mapped = (
            "commandcore.watch"
            if name == "commandcore.workspace"
            else "activity.watch"
            if name == "commandcore.viewer"
            else name
        )
        call = None
        watched = False
        if name in TASK_ACTION_TOOLS:
            try:
                owner, tag = self._task_context(
                    principal,
                    {},
                    host_session,
                )
            except ToolError:
                pass  # UI tracking never broadens or replaces device authorization.
            else:
                watched = self._task_store(self.tasks.ensure_active_task, owner, tag)
                call = self._task_store(self.tasks.begin_call, owner, tag, name)
        try:
            payload = await self._call_tools_impl(principal, mapped, args, host_session)
        except BaseException as exc:
            self._record_task_call(
                call,
                "interrupted"
                if isinstance(exc, BaseException) and not isinstance(exc, Exception)
                else "error",
            )
            raise
        if call:
            operation = payload.get("_ui_operation") or {}
            device_label = operation.get("device") or _cc_receipt(name, payload).get(
                "device", ""
            )
            status = payload.get("status") or (
                "error" if payload.get("error") else "returned"
            )
            if not self._record_task_call(call, status, device_label):
                payload = dict(
                    payload,
                    ui_tracking_warning="Task summary unavailable; operation result retained. Do not repeat a write based on this warning.",
                )
            elif watched:
                payload = _TrackedResult(payload)
        if name == "commandcore.watch":
            payload = dict(payload)
            try:
                owner, tag = self._task_context(principal, {}, host_session)
                task, adopted = self._task_store(self.tasks.start_or_adopt, owner, tag)
                current_row = self._task_store(self.tasks.get, owner, tag, task)
                payload.update(
                    task_available=True,
                    task_id=task,
                    adopted=adopted,
                    task=self.tasks.public(current_row),
                )
                if adopted:
                    live_events = []
                    try:
                        snap = self.tools.live_activity.snapshot(
                            principal,
                            [],
                            self.tools.db.list_accessible_devices(principal.subject)
                            if hasattr(self.tools, "db")
                            else [],
                            30,
                            include_details=False,
                            session_tag=tag,
                        )
                        live_events = snap.get("events", [])
                    except Exception:  # noqa: BLE001 - best-effort initial hydration
                        live_events = []
                    payload["events"] = self._merge_task_events(
                        principal,
                        owner,
                        tag,
                        current_row,
                        live_events,
                        include_details=True,
                        limit=30,
                    )
            except ToolError:
                payload.update(task_available=False)
        if task_row is not None:
            task_row = self._task_store(self.tasks.get, owner, tag, task_row["id"])
            payload = dict(payload)
            payload["events"] = self._merge_task_events(
                principal,
                owner,
                tag,
                task_row,
                payload.get("events", []),
                include_details=bool(args.get("include_details", False)),
                limit=min(50, args.get("limit", 50)),
            )
            payload["task"] = self.tasks.public(task_row)
        return payload

    def _merge_task_events(
        self,
        principal,
        owner,
        tag,
        task_row,
        live_events,
        *,
        include_details: bool = False,
        limit: int = 50,
    ):
        from datetime import datetime

        def seconds(value):
            try:
                return (
                    datetime.fromisoformat(value).timestamp()
                    if isinstance(value, str)
                    else float(value)
                )
            except (ValueError, TypeError, OverflowError):
                return None

        def in_task(event):
            timestamp = seconds(event.get("started_at"))
            return (
                timestamp is not None
                and task_row["started"] <= timestamp
                and (task_row["ended"] is None or timestamp <= task_row["ended"])
            )

        events = [dict(event) for event in (live_events or []) if in_task(event)]
        saved = self._task_store(self.tasks.history, owner, tag, task_row["id"])

        def matches(event, call):
            stamp = seconds(event.get("started_at"))
            start, end = seconds(call["started_at"]), seconds(call["finished_at"])
            return (
                event.get("tool") == call["tool"]
                and stamp is not None
                and start is not None
                and start <= stamp
                and (end is None or stamp <= end)
            )

        events += [
            call for call in saved if not any(matches(event, call) for event in events)
        ]
        events = sorted(
            events,
            key=lambda e: seconds(e.get("started_at")) or 0,
            reverse=True,
        )[:limit]
        timeline = getattr(self.tools, "timeline", None)
        if include_details and timeline is not None and hasattr(self.tools, "db"):
            op_ids = {
                e["operation_id"]
                for e in events
                if isinstance(e.get("operation_id"), str)
            }
            if op_ids:
                snaps = timeline.operation_snapshots(
                    principal,
                    tag,
                    self.tools.db.list_accessible_devices(principal.subject),
                    op_ids,
                )
                for event in events:
                    snap = snaps.get(event.get("operation_id"))
                    if snap:
                        summary = snap.get("summary") or {}
                        tl = {
                            k: summary[k]
                            for k in (
                                "command",
                                "output_policy",
                                "path",
                                "diff",
                                "bytes_written",
                                "replacements",
                                "managed_process_id",
                                "process_stopped",
                            )
                            if k in summary and summary[k] is not None
                        }
                        if snap.get("stdout"):
                            tl["stdout"] = snap["stdout"]
                        if snap.get("stderr"):
                            tl["stderr"] = snap["stderr"]
                        if snap.get("exit_code") is not None:
                            tl["exit_code"] = snap["exit_code"]
                        if snap.get("device_id"):
                            tl["device_id"] = snap["device_id"]
                        if snap.get("truncated"):
                            tl["truncated"] = True
                        if tl:
                            event["timeline"] = tl
        return events

    async def _call_tools_impl(self, principal, name, args, host_session):
        sink = {}
        token = operation_ui_context.set(sink)
        try:
            if host_session is None:
                payload = await self.tools.call(principal, name, args)
            else:
                payload = await self.tools.call(
                    principal, name, args, host_session=host_session
                )
            if (
                (name in RECEIPT_TOOLS or name == "shell.exec")
                and name in OPERATION_TOOLS
                and isinstance(payload, dict)
            ):
                payload = dict(payload)
                operation = {
                    "tool": name,
                    "kind": "activity",
                    "status": "returned",
                }
                tag = self._resolve_session_tag(principal, host_session)
                # Match the request-local immutable operation ID, never the latest
                # account event, tool name or timestamp. Reuse feed authorization.
                if tag and sink.get("operation_id") and hasattr(self.tools, "db"):
                    snapshot = self.tools.live_activity.snapshot(
                        principal,
                        [],
                        self.tools.db.list_accessible_devices(principal.subject),
                        50,
                        include_details=False,
                        session_tag=tag,
                    )
                    row = next(
                        (
                            x
                            for x in snapshot["events"]
                            if x.get("operation_id") == sink["operation_id"]
                        ),
                        None,
                    )
                    if row:
                        operation.update(row)
                        # Static cards need only the summary. Detailed activity
                        # remains behind the authorized conversation viewer.
                payload["_ui_operation"] = operation
            if name == "shell.exec" and isinstance(payload, dict):
                payload = dict(payload)
                payload["shell_card"] = build_shell_card(args, payload)
            return payload
        finally:
            operation_ui_context.reset(token)

    def _stream_call(
        self,
        principal,
        name,
        args,
        req_id,
        modern,
        progress_token,
        *,
        host_session=None,
    ):
        from .activity import observer

        async def stream():
            queue = asyncio.Queue()

            async def event(event):
                await queue.put(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": progress_token,
                            "progress": 0 if event["status"] == "running" else 1,
                            "total": 1,
                            "message": f"{event['tool']} [{event['execution_id']}] {event['status']}",
                        },
                    }
                )

            async def run():
                token = observer.set(event)
                try:
                    try:
                        payload = await self._call_tools(
                            principal, name, args, host_session
                        )
                        result = self._present_result(name, payload, modern)
                    except ToolError as exc:
                        self.metrics.inc("commandcore_mcp_errors_total")
                        result = _tool_error(exc.code, exc.message, modern)
                        if name in OPERATION_TOOLS:
                            result["_meta"] = {
                                "commandcore/operation": {
                                    "tool": name,
                                    "kind": "activity",
                                    "status": "error",
                                }
                            }
                        if (
                            exc.code == "insufficient_scope"
                            and principal.auth_kind == "oauth2"
                            and self.scope_challenge
                        ):
                            result.setdefault("_meta", {})["mcp/www_authenticate"] = [
                                self.scope_challenge(
                                    _step_up_scope_string(
                                        principal.scopes,
                                        self.tools._required_scope(name),
                                    )
                                )
                            ]
                        if name in RECEIPT_TOOLS:
                            meta = dict(result.get("_meta") or {})
                            meta.update(
                                {
                                    "ui": {"resourceUri": RECEIPT_UI_URI},
                                    "ui/resourceUri": RECEIPT_UI_URI,
                                    "openai/outputTemplate": RECEIPT_UI_URI,
                                    "commandcore/receipt": _cc_receipt(
                                        name, {"status": "error"}
                                    ),
                                }
                            )
                            result["_meta"] = meta
                            if isinstance(result.get("structuredContent"), dict):
                                result["structuredContent"]["_ui_receipt"] = (
                                    _cc_receipt(name, {"status": "error"})
                                )
                    # Modern clients require the same server identity on errors
                    # as on non-streamed responses. Preserve existing UI metadata.
                    if modern:
                        result = _with_server_info(
                            result, self.server_version, self.name, self.icons
                        )
                    await queue.put({"jsonrpc": "2.0", "id": req_id, "result": result})
                finally:
                    observer.reset(token)
                    await queue.put(None)

            task = asyncio.create_task(run())
            try:
                while True:
                    message = await queue.get()
                    if message is None:
                        break
                    yield (
                        "event: message\ndata: "
                        + json.dumps(message, ensure_ascii=False)
                        + "\n\n"
                    )
                await task
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )
