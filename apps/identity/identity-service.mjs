import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { betterAuth } from 'better-auth';
import { jwt } from 'better-auth/plugins';
import { getMigrations } from 'better-auth/db/migration';
import { toNodeHandler } from 'better-auth/node';
import { oauthProvider, oauthProviderAuthServerMetadata, oauthProviderOpenIdConfigMetadata } from '@better-auth/oauth-provider';
import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';
import { buildCimdPolicy } from './cimd-policy.mjs';
import { normalizePublicDcrBody } from './dcr-policy.mjs';

const mode = process.argv[2] ?? 'serve';
if (!['serve', 'provision-user', 'register-panel'].includes(mode)) throw Error('invalid identity service mode');
const state = process.env.COMMANDCORE_IDENTITY_STATE;
if (!state || !state.startsWith('/')) throw Error('absolute identity state directory required');
mkdirSync(state, { recursive: true, mode: 0o700 });
if ((statSync(state).mode & 0o077) !== 0) throw Error('identity state directory must be private');
process.umask(0o077);
const publicUrl = new URL(process.env.COMMANDCORE_IDENTITY_ORIGIN ?? '');
if (publicUrl.protocol !== 'https:' || publicUrl.username || publicUrl.password ||
    publicUrl.pathname !== '/' || publicUrl.search || publicUrl.hash) {
  throw Error('identity origin must be a bare HTTPS origin');
}
const origin = publicUrl.origin;
const prefix = '/identity/api';
const issuer = origin + prefix;
const resource = origin + '/mcp';
const port = Number(process.env.COMMANDCORE_IDENTITY_PORT ?? '43117');
if (!Number.isInteger(port) || port < 1024 || port > 65535) throw Error('invalid identity port');
const scopes = ['openid', 'profile', 'email', 'offline_access', 'commandcore:read', 'commandcore:standard', 'commandcore:full'];
const cimdPolicy = buildCimdPolicy({
  allowlistRaw: process.env.COMMANDCORE_IDENTITY_CIMD_CLIENTS ?? '',
  policy: (process.env.COMMANDCORE_IDENTITY_CIMD_POLICY ?? 'allowlist').trim() || 'allowlist',
});
const allowPublicDcr = process.env.COMMANDCORE_IDENTITY_ALLOW_PUBLIC_DCR === 'true';
const googleId = process.env.COMMANDCORE_IDENTITY_GOOGLE_CLIENT_ID ?? '';
const googleFile = process.env.COMMANDCORE_IDENTITY_GOOGLE_CLIENT_SECRET_FILE ?? '';
if (Boolean(googleId) !== Boolean(googleFile)) throw Error('Google configuration is incomplete');
const google = googleId ? { clientId: googleId, clientSecret: readFileSync(googleFile, 'utf8').trim() } : undefined;
if (google && !google.clientSecret) throw Error('Google secret is empty');
function localSecret(name) {
  const path = join(state, name);
  try {
    writeFileSync(path, randomBytes(48).toString('hex'), { mode: 0o600, flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  if ((statSync(path).mode & 0o077) !== 0) throw Error('identity secret file must be private');
  const value = readFileSync(path, 'utf8');
  if (!/^[0-9a-f]{96}$/.test(value)) throw Error('invalid identity secret');
  return value;
}
const secret = localSecret('auth-secret');
const enrollment = randomBytes(48).toString('hex');
function same(a, b) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
const database = new DatabaseSync(join(state, 'identity.sqlite3'));
database.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
const auth = betterAuth({
  baseURL: origin, basePath: prefix, secret, database,
  emailAndPassword: { enabled: true, disableSignUp: mode !== 'provision-user', minPasswordLength: 12, autoSignIn: false },
  account: { accountLinking: { enabled: false } },
  ...(google ? { socialProviders: { google } } : {}),
  disabledPaths: ['/token'],
  advanced: { cookiePrefix: 'commandcore_identity', useSecureCookies: true, ipAddress: { ipAddressHeaders: ['x-real-ip'] } },
  trustedOrigins: [origin],
  rateLimit: { enabled: true, window: 60, max: 100 },
  plugins: [
    jwt({ disableSettingJwtHeader: true, jwks: { keyPairConfig: { alg: 'RS256' } } }),
    oauthProvider({
      loginPage: '/identity/login', consentPage: '/identity/consent', scopes,
      resources: [{ identifier: resource, allowedScopes: scopes }],
      clientRegistrationDefaultResources: [resource], clientRegistrationAllowedResources: [resource],
      allowDynamicClientRegistration: mode === 'register-panel' || allowPublicDcr,
      allowUnauthenticatedClientRegistration: mode !== 'register-panel' && allowPublicDcr,
      ...(mode === 'register-panel' ? {
        validateInitialAccessToken: ({ initialAccessToken }) => same(initialAccessToken, enrollment) ? {} : false,
      } : {}),
      clientRegistrationDefaultScopes: scopes, clientRegistrationAllowedScopes: scopes, clientRegistrationRequirePKCE: true,
      resourcePrivileges: async () => false, clientPrivileges: async () => false,
      grantTypes: ['authorization_code', 'refresh_token'], refreshTokenReuseInterval: 0,
      rateLimit: { register: { window: 60, max: 20 } },
    }),
    ...(cimdPolicy.enabled ? [cimd({
      fetchClientMetadataResource, metadataProfile: 'mcp-2026-07-28',
      isMetadataDocumentUrlAllowed: url => cimdPolicy.isAllowed(url),
    })] : []),
  ],
});
const migrations = await getMigrations(auth.options);
await migrations.runMigrations();
async function localRequest(path, body, headers = {}) {
  return auth.handler(new Request(issuer + path, {
    method: 'POST', headers: { origin, 'content-type': 'application/json', accept: 'application/json', ...headers },
    body: JSON.stringify(body),
  }));
}
if (mode === 'provision-user') {
  // Local offline operator command. No password argument, output or network listener.
  const { name, email, password } = JSON.parse(readFileSync(0, 'utf8'));
  if (typeof name !== 'string' || typeof email !== 'string' || typeof password !== 'string' ||
      !name.trim() || !email.trim() || password.length < 12) throw Error('invalid local account input');
  if (database.prepare('SELECT 1 FROM user WHERE lower(email)=lower(?)').get(email.trim())) throw Error('account already exists');
  const response = await localRequest('/sign-up/email', { name, email, password });
  if (!response.ok) throw Error('local account provisioning failed: ' + response.status);
  console.log('Account created; email verification not asserted.');
  database.close();
} else if (mode === 'register-panel') {
  const file = join(state, 'panel-client-id');
  let existing;
  try { existing = readFileSync(file, 'utf8').trim(); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (existing) {
    if (!database.prepare('SELECT 1 FROM oauthClient WHERE clientId=?').get(existing)) throw Error('stored panel client is missing; operator review required');
    console.log(existing);
  } else {
    const response = await localRequest('/oauth2/register', {
      client_name: 'CommandCore workspace', redirect_uris: [origin + '/auth/callback'],
      token_endpoint_auth_method: 'none', application_type: 'web',
      grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], scope: scopes.join(' '),
    }, { authorization: 'Bearer ' + enrollment });
    if (response.status !== 201) throw Error('local panel registration failed: ' + response.status);
    const client = await response.json();
    if (!client.client_id || client.client_secret) throw Error('unexpected panel registration result');
    writeFileSync(file, client.client_id + '\n', { mode: 0o600, flag: 'wx' });
    console.log(client.client_id);
  }
  database.close();
} else {
  // The public identity UI is a reviewed local asset bundle. Keep the
  // rendered page free from credentials and runtime user data.
  const googleButton = `<button type="button" id="google" class="primary-button">
    <svg class="google-icon" viewBox="0 0 48 48" aria-hidden="true">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.27 5.48-4.8 7.18l7.73 6c4.51-4.18 7.11-10.36 7.11-17.65z"/>
      <path fill="#FBBC05" d="M10.53 28.59a14.4 14.4 0 0 1-.75-4.59c0-1.59.27-3.13.74-4.59l-7.98-6.2A23.9 23.9 0 0 0 0 24c0 3.87.93 7.54 2.56 10.78l7.97-6.19z"/>
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.8l-7.73-6c-2.15 1.45-4.92 2.3-8.17 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/>
    </svg><span>Continue with Google</span></button>`;
  const loginHtml = readFileSync(new URL('./ui/login.html', import.meta.url), 'utf8')
    .replace('<!-- GOOGLE_BUTTON -->', google ? googleButton : '');
  const consentHtml = readFileSync(new URL('./ui/consent.html', import.meta.url), 'utf8');
  const completeHtml = readFileSync(new URL('./ui/complete.html', import.meta.url), 'utf8');
  const loginJs = readFileSync(new URL('./ui/login.js', import.meta.url), 'utf8');
  const consentJs = readFileSync(new URL('./ui/consent.js', import.meta.url), 'utf8');
  const completeJs = readFileSync(new URL('./ui/complete.js', import.meta.url), 'utf8');
  const css = readFileSync(new URL('./ui/style.css', import.meta.url), 'utf8');
  const handler = toNodeHandler(auth);
  function send(res, status, type, body) {
    res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" });
    res.end(body);
  }
  const as = oauthProviderAuthServerMetadata(auth), oidc = oauthProviderOpenIdConfigMetadata(auth);
  const server = createServer(async (req, res) => {
    try {
      const u = new URL(req.url, origin);
      // Only the loopback reverse proxy may reach this listener. Never trust
      // forwarded host/proto from a caller to determine the OAuth issuer.
      if (req.headers.host !== publicUrl.host || u.origin !== origin ||
          !req.url.startsWith('/') || req.url.startsWith('//')) return send(res, 400, 'text/plain', 'invalid host');
      req.headers['x-forwarded-proto'] = 'https';
      req.headers['x-forwarded-host'] = publicUrl.host;
      delete req.headers.forwarded;
      if (req.method === 'GET') {
        if (u.pathname === '/identity/healthz') { database.prepare('SELECT 1').get(); return send(res, 200, 'application/json', '{"status":"ok"}'); }
        const staticMap = {
          '/identity/login': ['text/html; charset=utf-8', loginHtml], '/identity/consent': ['text/html; charset=utf-8', consentHtml],
          '/identity/complete': ['text/html; charset=utf-8', completeHtml],
          '/identity/login.js': ['text/javascript; charset=utf-8', loginJs], '/identity/consent.js': ['text/javascript; charset=utf-8', consentJs],
          '/identity/complete.js': ['text/javascript; charset=utf-8', completeJs], '/identity/style.css': ['text/css; charset=utf-8', css],
        };
        if (Object.hasOwn(staticMap, u.pathname)) return send(res, 200, ...staticMap[u.pathname]);
        if (u.pathname === '/.well-known/oauth-authorization-server' + prefix || u.pathname === prefix + '/.well-known/openid-configuration') {
          const response = await (u.pathname.startsWith('/.well-known/') ? as : oidc)(new Request(u.href));
          return send(res, response.status, 'application/json', await response.text());
        }
      }
      if (!u.pathname.startsWith(prefix + '/')) return send(res, 404, 'text/plain', 'not found');
      // Client provisioning is offline-only; avoid exposing management routes.
      const apiPath = u.pathname.slice(prefix.length);
      if (apiPath === '/sign-up/email' || (!allowPublicDcr && apiPath === '/oauth2/register') ||
          apiPath.startsWith('/admin/') || /(?:create|update|delete|rotate)-client$/.test(apiPath)) return send(res, 404, 'text/plain', 'not found');
      if (allowPublicDcr && req.method === 'POST' && apiPath === '/oauth2/register') {
        const chunks = [];
        let total = 0;
        for await (const chunk of req) {
          total += chunk.length;
          if (total > 65536) return send(res, 413, 'application/json', '{"error":"invalid_client_metadata"}');
          chunks.push(chunk);
        }
        const rawText = Buffer.concat(chunks).toString('utf8');
        const { text } = normalizePublicDcrBody(rawText);
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (v === undefined || k === 'content-length') continue;
          if (Array.isArray(v)) v.forEach(item => headers.append(k, item));
          else headers.set(k, v);
        }
        const response = await auth.handler(new Request(u.href, { method: 'POST', headers, body: text }));
        const respHeaders = {};
        response.headers.forEach((value, key) => { respHeaders[key] = value; });
        res.writeHead(response.status, respHeaders);
        res.end(Buffer.from(await response.arrayBuffer()));
        return;
      }
      return await handler(req, res);
    } catch {
      if (!res.headersSent) send(res, 500, 'text/plain', 'identity request failed'); else res.end();
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.listen(port, '127.0.0.1', () => console.log('IDENTITY_READY'));
  process.on('SIGTERM', () => server.close(() => { database.close(); process.exit(0); }));
}
