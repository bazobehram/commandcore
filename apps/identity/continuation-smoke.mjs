import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { runInNewContext } from 'node:vm';
import { buildCimdPolicy, isPublicHttpsCimdUrl } from './cimd-policy.mjs';

// Verify CIMD policy accepts Claude MCP metadata URLs and rejects SSRF targets.
const allowlist = buildCimdPolicy({
  allowlistRaw: 'https://chatgpt.com/connector_platform_oauth_redirect/metadata.json',
});
assert.equal(allowlist.enabled, true);
assert.equal(allowlist.isAllowed('https://claude.ai/oauth/mcp-oauth-client-metadata'), true);
assert.equal(allowlist.isAllowed('https://claude.ai/oauth/claude-code-client-metadata'), true);
assert.equal(allowlist.isAllowed('https://unlisted.example/metadata.json'), false);

const publicPolicy = buildCimdPolicy({ policy: 'public' });
assert.equal(publicPolicy.enabled, true);
assert.equal(publicPolicy.isAllowed('https://claude.ai/oauth/mcp-oauth-client-metadata'), true);
assert.equal(publicPolicy.isAllowed('https://cursor.com/oauth/client-metadata.json'), true);
for (const unsafe of [
  'http://claude.ai/oauth/mcp-oauth-client-metadata',
  'https://127.0.0.1/metadata.json',
  'https://169.254.169.254/latest/meta-data',
  'https://[::1]/metadata.json',
  'https://localhost/metadata.json',
  'https://service.local/metadata.json',
  'https://service.internal/metadata.json',
  'https://user:pass@claude.ai/oauth/mcp-oauth-client-metadata',
  'https://claude.ai:8443/oauth/mcp-oauth-client-metadata',
  'https://claude.ai/',
  'https://claude.ai/oauth/meta?x=1',
]) {
  assert.equal(isPublicHttpsCimdUrl(unsafe), false, 'must reject unsafe URL: ' + unsafe);
  assert.equal(publicPolicy.isAllowed(unsafe), false, 'public policy must reject: ' + unsafe);
}

const origin = 'https://identity.example';
const probe = createServer().listen(0, '127.0.0.1');
await once(probe, 'listening');
const port = probe.address().port;
probe.close();
await once(probe, 'close');
const state = mkdtempSync(join(tmpdir(), 'cc-auth-'));
const env = { PATH: process.env.PATH, COMMANDCORE_IDENTITY_ORIGIN: origin,
  COMMANDCORE_IDENTITY_STATE: state, COMMANDCORE_IDENTITY_PORT: String(port) };
const cookies = new Map();
const api = '/identity/api';
function send(path, options = {}) {
  const headers = { host: 'identity.example', origin, cookie: [...cookies.values()].join('; '),
    ...options.headers };
  return new Promise((resolve, reject) => {
    const req = request({ hostname: '127.0.0.1', port, path, headers, method: options.method || 'GET' }, res => {
      for (const entry of res.headers['set-cookie'] || []) cookies.set(entry.split('=')[0], entry.split(';')[0]);
      let body = '';
      res.on('data', part => { body += part; });
      res.on('end', () => resolve({ status: res.statusCode, ok: res.statusCode < 300,
        location: res.headers.location, json: () => JSON.parse(body) }));
    });
    req.on('error', reject);
    req.end(options.body);
  });
}
const post = (path, data) => send(api + path, { method: 'POST', headers: {
  'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(data) });
let server;
try {
  const user = { name: 'Fixture', email: 'test@example.org', password: randomBytes(24).toString('hex') };
  const setup = (mode, input) => execFileSync(process.execPath, ['identity-service.mjs', mode],
    { env, input, encoding: 'utf8' }).trim();
  setup('provision-user', JSON.stringify(user));
  const client_id = setup('register-panel');
  server = spawn(process.execPath, ['identity-service.mjs'], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw Error('startup failed'); })]);
  const redirect_uri = origin + '/auth/callback';
  const resource = origin + '/mcp';
  for (const attempt of [1, 2, 3]) {
    cookies.clear();
    const verifier = randomBytes(48).toString('base64url');
    const query = new URLSearchParams({ client_id, redirect_uri, response_type: 'code', resource,
      scope: 'commandcore:read offline_access', state: String(attempt), prompt: attempt === 3 ? 'login consent' : 'consent',
      code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url') });
    const start = await send(api + '/oauth2/authorize?' + query);
    const login = new URL(start.location, origin);
    assert.equal(login.pathname, '/identity/login');
    assert(login.searchParams.has('sig'));
    const signed = login.search.slice(1);
    const credentials = { email: user.email, password: user.password };
    let consent;
    if (attempt === 3) {
      // A fresh authentication must satisfy prompt=login through the provider hook.
      const response = await post('/sign-in/email', { ...credentials, oauth_query: signed });
      assert.equal(response.status, 200);
      consent = new URL(response.json().url, origin);
    } else {
      // Exercise the completion page when a session already exists.
      assert.equal((await post('/sign-in/email', credentials)).status, 200);
      assert.equal((await post('/oauth2/continue', { oauth_query: signed })).status, 400);
      assert(!(await post('/oauth2/continue', { oauth_query: signed + 'x', postLogin: true })).ok);
      const location = { origin, search: login.search, assign(url) { this.next = url; } };
      const node = { classList: { add() {}, remove() {} } };
      await runInNewContext(readFileSync('ui/complete.js', 'utf8'), {
        location, URL, URLSearchParams, document: { querySelector: () => node }, fetch: send
      });
      assert(location.next, 'signed completion must reach consent');
      consent = new URL(location.next);
    }
    assert.equal(consent.pathname, '/identity/consent');
    const allow = await post('/oauth2/consent', { accept: true, oauth_query: consent.search.slice(1) });
    assert.equal(allow.status, 200);
    const callback = new URL(allow.json().url);
    assert.equal(callback.origin + callback.pathname, redirect_uri);
    assert.equal(callback.searchParams.get('state'), String(attempt));
    const token = await send(api + '/oauth2/token', { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id, resource, redirect_uri,
        code_verifier: verifier, code: callback.searchParams.get('code') }).toString() });
    assert.equal(token.status, 200);
    const issued = token.json();
    assert(issued.access_token && issued.refresh_token);
    const claims = JSON.parse(Buffer.from(issued.access_token.split('.')[1], 'base64url'));
    assert([claims.aud].flat().includes(resource));
    assert.equal(claims.iss, origin + api);
    assert.equal(claims.client_id || claims.azp, client_id);
    assert(claims.scope.split(' ').includes('commandcore:read'));
    const revoked = await send(api + '/oauth2/revoke', { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id, token: issued.refresh_token, token_type_hint: 'refresh_token' }).toString() });
    assert.equal(revoked.status, 200);
    const retry = await send(api + '/oauth2/token', { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', client_id, resource, refresh_token: issued.refresh_token }).toString() });
    assert.equal(retry.status, 400);
    assert.equal(retry.json().error, 'invalid_grant');
  }
  console.log('PASS fresh account, signed continuation, consent, PKCE, revocation, reconnect and forced login');
} finally {
  if (server && server.exitCode === null) { server.kill(); await once(server, 'exit'); }
  rmSync(state, { recursive: true, force: true });
}
