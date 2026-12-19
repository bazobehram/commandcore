export const DEFAULT_MCP_CIMD_CLIENTS = Object.freeze([
  'https://claude.ai/oauth/mcp-oauth-client-metadata',
  'https://claude.ai/oauth/claude-code-client-metadata',
]);

const RESERVED_TLDS = new Set([
  'local', 'lan', 'internal', 'localhost', 'home', 'arpa', 'invalid', 'example', 'test',
]);
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function isPublicHttpsCimdUrl(raw) {
  if (typeof raw !== 'string' || !raw || raw.length > 2048) return false;
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || u.hash || u.search) return false;
  if (u.href !== raw || u.pathname === '/' || u.pathname.includes('//')) return false;
  const host = u.hostname.toLowerCase();
  if (!host || host.includes(':') || IPV4_RE.test(host) || host.endsWith('.')) return false;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  if (labels.some(l => !l || l.length > 63 || !/^[a-z0-9-]+$/.test(l) || l.startsWith('-') || l.endsWith('-'))) {
    return false;
  }
  if (RESERVED_TLDS.has(labels.at(-1)) || host === 'localhost') return false;
  return true;
}

export function buildCimdPolicy({ allowlistRaw = '', policy = 'allowlist' } = {}) {
  if (!['allowlist', 'public'].includes(policy)) throw Error('invalid CIMD policy');
  const explicit = new Set(allowlistRaw.split(',').map(x => x.trim()).filter(Boolean));
  for (const client of explicit) {
    const url = new URL(client);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.href !== client) {
      throw Error('invalid CIMD client allowlist URL');
    }
  }
  const reviewed = new Set([...explicit, ...(explicit.size ? DEFAULT_MCP_CIMD_CLIENTS : [])]);
  const enabled = policy === 'public' || reviewed.size > 0;
  return {
    enabled,
    isAllowed(url) {
      if (reviewed.has(url)) return true;
      return policy === 'public' && isPublicHttpsCimdUrl(url);
    },
  };
}
