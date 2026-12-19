import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { request, createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const origin = 'https://identity.example.invalid';
const host = new URL(origin).host;
const issuer = origin + '/identity/api';
const state = await mkdtemp(join(tmpdir(), 'cc-identity-smoke-'));
const probe = createServer();
await new Promise((resolve, reject) => {
  probe.once('error', reject);
  probe.listen(0, '127.0.0.1', resolve);
});
const port = probe.address().port;
await new Promise(resolve => probe.close(resolve));
let child;
function http(path, method = 'GET', requestHost = host) {
  return new Promise((resolve, reject) => {
    const headers = { host: requestHost, accept: 'application/json' };
    if (method === 'POST') {
      headers['content-type'] = 'application/json';
      headers['content-length'] = 2;
    }
    const req = request({ hostname: '127.0.0.1', port, path, method, headers, timeout: 2000 }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(Error('HTTP timeout')));
    req.end(method === 'POST' ? '{}' : undefined);
  });
}
try {
  child = spawn(process.execPath, [fileURLToPath(new URL('./identity-service.mjs', import.meta.url))], {
    env: { PATH: process.env.PATH, HOME: state, COMMANDCORE_IDENTITY_STATE: state,
      COMMANDCORE_IDENTITY_ORIGIN: origin, COMMANDCORE_IDENTITY_PORT: String(port),
      COMMANDCORE_IDENTITY_CIMD_CLIENTS: 'https://client.example.invalid/metadata.json',
      DO_NOT_TRACK: '1', BETTER_AUTH_TELEMETRY: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(Error('identity startup timeout')), 15000);
    child.once('error', error => { clearTimeout(timeout); reject(error); });
    child.once('exit', code => { clearTimeout(timeout); reject(Error('identity exited: ' + code)); });
    child.stdout.on('data', chunk => {
      if (chunk.toString().includes('IDENTITY_READY')) { clearTimeout(timeout); resolve(); }
    });
    child.stderr.resume();
  });
  assert.equal((await http('/identity/healthz')).status, 200);
  for (const path of ['/.well-known/oauth-authorization-server/identity/api', '/identity/api/.well-known/openid-configuration']) {
    const result = await http(path);
    assert.equal(result.status, 200);
    const metadata = JSON.parse(result.body);
    assert.equal(metadata.issuer, issuer);
    assert.equal(metadata.authorization_endpoint, issuer + '/oauth2/authorize');
    assert.equal(metadata.token_endpoint, issuer + '/oauth2/token');
    assert.equal(metadata.jwks_uri, issuer + '/jwks');
    assert.equal(metadata.client_id_metadata_document_supported, true);
    assert(metadata.code_challenge_methods_supported.includes('S256'));
    assert(!metadata.grant_types_supported.includes('client_credentials'));
    assert(!metadata.scopes_supported.includes('commandcore:admin'));
    assert(!metadata.registration_endpoint);
  }
  assert.equal((await http('/identity/healthz', 'GET', 'wrong.invalid')).status, 400);
  const login = await http('/identity/login');
  assert.equal(login.status, 200);
  assert(login.headers['content-security-policy'].includes("frame-ancestors 'none'"));
  assert(login.body.includes('id="login"'));
  assert(!login.body.includes('id="google"'));
  assert(login.body.includes('Welcome back.'));
  assert(login.body.includes('id="email-choice"'));
  assert(login.body.includes('/brand/commandcore-mark.png'));
  assert(login.headers['content-security-policy'].includes("img-src 'self'"));
  for (const path of ['/identity/complete', '/identity/complete.js', '/identity/login.js',
                      '/identity/consent', '/identity/consent.js', '/identity/style.css']) {
    assert.equal((await http(path)).status, 200, 'identity UI missing: ' + path);
  }
  assert.equal((await http('/identity/private.js')).status, 404);
  assert.equal((await http('/identity/api/oauth2/register', 'POST')).status, 404);
  assert.equal((await http('/identity/api/admin/oauth2/create-client', 'POST')).status, 404);
  assert.equal((await http('/identity/api/sign-up/email', 'POST')).status, 404);
  console.log('IDENTITY_ANONYMOUS_SMOKE_PASS: health, discovery, issuer, PKCE, CIMD, host validation, login, public provisioning denial');
} finally {
  if (child && child.exitCode === null && child.signalCode === null) {
    await new Promise(resolve => {
      child.once('exit', resolve);
      child.kill('SIGTERM');
    });
  }
  await rm(state, { recursive: true, force: true });
}
