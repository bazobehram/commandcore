import assert from 'node:assert/strict';
import { isNativeRedirectUri, normalizePublicDcrBody } from './dcr-policy.mjs';

// Loopback and custom-scheme desktop redirect URIs are native.
assert.equal(isNativeRedirectUri('http://localhost:8787'), true);
assert.equal(isNativeRedirectUri('http://localhost:8787/callback'), true);
assert.equal(isNativeRedirectUri('http://127.0.0.1:43210/oauth/callback'), true);
assert.equal(isNativeRedirectUri('http://[::1]:8787/cb'), true);
assert.equal(isNativeRedirectUri('cursor://anysphere.cursor-retrieval/oauth/user-commandcore/callback'), true);
assert.equal(isNativeRedirectUri('vscode://vscode.mcp/oauth/callback'), true);

// Web HTTPS, non-loopback HTTP, fragments, credentials, and dangerous schemes are never native.
assert.equal(isNativeRedirectUri('https://chatgpt.com/connector/oauth/Ce4JfJDfjWJF'), false);
assert.equal(isNativeRedirectUri('https://claude.ai/api/mcp/auth_callback'), false);
assert.equal(isNativeRedirectUri('https://localhost:8787/callback'), false);
assert.equal(isNativeRedirectUri('http://example.com/callback'), false);
assert.equal(isNativeRedirectUri('http://localhost:8787/cb#frag'), false);
assert.equal(isNativeRedirectUri('http://user:pass@localhost:8787/cb'), false);
assert.equal(isNativeRedirectUri('javascript:alert(1)'), false);
assert.equal(isNativeRedirectUri('file:///etc/passwd'), false);

// Cursor-style DCR payload without application_type -> inferred as public native client.
const cursorRaw = JSON.stringify({
  client_name: 'Cursor',
  redirect_uris: ['http://localhost:8787'],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
});
const cursorNorm = normalizePublicDcrBody(cursorRaw);
assert.equal(cursorNorm.changed, true);
const cursorParsed = JSON.parse(cursorNorm.text);
assert.equal(cursorParsed.application_type, 'native');
assert.equal(cursorParsed.token_endpoint_auth_method, 'none');
assert.deepEqual(cursorParsed.redirect_uris, ['http://localhost:8787']);

// Custom-scheme + loopback combined payload -> inferred as native.
const ideRaw = JSON.stringify({
  client_name: 'VS Code',
  redirect_uris: ['vscode://vscode.mcp/oauth/callback', 'http://127.0.0.1:33418/callback'],
  token_endpoint_auth_method: 'none',
});
const ideNorm = normalizePublicDcrBody(ideRaw);
assert.equal(ideNorm.changed, true);
assert.equal(JSON.parse(ideNorm.text).application_type, 'native');

// ChatGPT / OpenAI / Claude web HTTPS clients pass through byte-for-byte untouched.
const chatgptRaw = JSON.stringify({
  client_name: 'ChatGPT',
  redirect_uris: ['https://chatgpt.com/connector/oauth/Ce4JfJDfjWJF'],
  token_endpoint_auth_method: 'none',
});
const chatgptNorm = normalizePublicDcrBody(chatgptRaw);
assert.equal(chatgptNorm.changed, false);
assert.equal(chatgptNorm.text, chatgptRaw);

// Explicit application_type: "web" is respected (not overridden).
const explicitWebRaw = JSON.stringify({
  client_name: 'Explicit Web',
  application_type: 'web',
  redirect_uris: ['http://localhost:8787'],
  token_endpoint_auth_method: 'none',
});
assert.equal(normalizePublicDcrBody(explicitWebRaw).changed, false);

// Mixed web + loopback is NOT rewritten.
const mixedRaw = JSON.stringify({
  client_name: 'Mixed',
  redirect_uris: ['https://example.com/cb', 'http://localhost:8787'],
  token_endpoint_auth_method: 'none',
});
assert.equal(normalizePublicDcrBody(mixedRaw).changed, false);

// Confidential client auth method is NOT rewritten.
const secretClientRaw = JSON.stringify({
  client_name: 'Confidential',
  redirect_uris: ['http://localhost:8787'],
  token_endpoint_auth_method: 'client_secret_basic',
});
assert.equal(normalizePublicDcrBody(secretClientRaw).changed, false);

// End-to-end verification against live Better Auth with public DCR enabled.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';

const stateDir = mkdtempSync(join(tmpdir(), 'cc-dcr-e2e-'));
const port = 43295 + Math.floor(Math.random() * 400);
const child = spawn(process.execPath, ['identity-service.mjs', 'serve'], {
  cwd: new URL('.', import.meta.url),
  env: {
    ...process.env,
    COMMANDCORE_IDENTITY_STATE: stateDir,
    COMMANDCORE_IDENTITY_ORIGIN: 'https://example.test',
    COMMANDCORE_IDENTITY_PORT: String(port),
    COMMANDCORE_IDENTITY_ALLOW_PUBLIC_DCR: 'true',
    COMMANDCORE_IDENTITY_CIMD_POLICY: 'allowlist',
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});

function postDcr(payload) {
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1',
      port,
      path: '/identity/api/oauth2/register',
      method: 'POST',
      headers: {
        host: 'example.test',
        'content-type': 'application/json',
        'x-real-ip': '198.51.100.10',
        'content-length': Buffer.byteLength(body),
      },
    }, res => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

try {
  await new Promise((resolve, reject) => {
    let out = '';
    child.stdout.on('data', d => { out += d; if (out.includes('IDENTITY_READY')) resolve(); });
    child.stderr.on('data', d => process.stderr.write(d));
    child.on('exit', c => reject(new Error('identity-service exited early with ' + c)));
  });

  const cursorRes = await postDcr({
    client_name: 'Cursor',
    redirect_uris: ['http://localhost:8787'],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
  });
  assert.equal(cursorRes.status, 201, 'Cursor loopback DCR failed: ' + cursorRes.body);
  assert.ok(JSON.parse(cursorRes.body).client_id);

  const vscodeRes = await postDcr({
    client_name: 'VS Code',
    redirect_uris: ['vscode://vscode.mcp/oauth/callback'],
    token_endpoint_auth_method: 'none',
  });
  assert.equal(vscodeRes.status, 201, 'VS Code custom-scheme DCR failed: ' + vscodeRes.body);

  const chatgptRes = await postDcr({
    client_name: 'ChatGPT',
    redirect_uris: ['https://chatgpt.com/connector/oauth/Ce4JfJDfjWJF'],
    token_endpoint_auth_method: 'none',
  });
  assert.equal(chatgptRes.status, 201, 'ChatGPT HTTPS DCR failed: ' + chatgptRes.body);

  const evilRes = await postDcr({
    client_name: 'Evil',
    redirect_uris: ['http://evil.example/cb'],
    token_endpoint_auth_method: 'none',
  });
  assert.equal(evilRes.status, 400, 'Non-loopback HTTP redirect URI must be rejected');

  console.log('DCR_POLICY_SMOKE_PASS: native loopback/custom-scheme inference works end-to-end; web HTTPS clients untouched');
} finally {
  if (child.exitCode === null) {
    child.kill('SIGTERM');
    await new Promise(resolve => child.once('exit', resolve));
  }
  rmSync(stateDir, { recursive: true, force: true });
}
