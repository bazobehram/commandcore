const BLOCKED_CUSTOM_SCHEMES = new Set([
  'http:', 'https:', 'javascript:', 'data:', 'vbscript:',
  'file:', 'blob:', 'about:', 'mailto:', 'tel:', 'ws:', 'wss:', 'ftp:',
]);

export function isNativeRedirectUri(uri) {
  if (typeof uri !== 'string' || !uri || uri.includes('#')) return false;
  let url;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.username.length > 0 || url.password.length > 0) return false;
  if (url.protocol === 'http:') {
    return url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  }
  if (url.protocol === 'https:') return false;
  return !BLOCKED_CUSTOM_SCHEMES.has(url.protocol);
}

/**
 * Normalize public RFC 7591 Dynamic Client Registration requests for native
 * desktop/IDE MCP clients (Cursor, VS Code, Windsurf, Antigravity, Codex CLI).
 *
 * Many MCP desktop clients register RFC 8252 loopback (`http://localhost:...`,
 * `http://127.0.0.1:...`) or custom-scheme (`cursor://...`, `vscode://...`)
 * redirect URIs without explicitly setting `application_type: "native"`.
 * Better Auth defaults missing `application_type` to `"web"`, which rejects
 * loopback and custom-scheme redirect URIs.
 *
 * Web HTTPS clients (ChatGPT, Claude, etc.) are never modified.
 */
export function normalizePublicDcrBody(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    return { changed: false, text: rawText };
  }
  let body;
  try {
    body = JSON.parse(rawText);
  } catch {
    return { changed: false, text: rawText };
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { changed: false, text: rawText };
  }
  if (body.application_type !== undefined && body.application_type !== null && body.application_type !== '') {
    return { changed: false, text: rawText };
  }
  const authMethod = body.token_endpoint_auth_method;
  if (authMethod !== undefined && authMethod !== null && authMethod !== '' && authMethod !== 'none') {
    return { changed: false, text: rawText };
  }
  if (!Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0) {
    return { changed: false, text: rawText };
  }
  if (!body.redirect_uris.every(isNativeRedirectUri)) {
    return { changed: false, text: rawText };
  }
  const normalized = {
    ...body,
    application_type: 'native',
    token_endpoint_auth_method: 'none',
  };
  return { changed: true, text: JSON.stringify(normalized) };
}
