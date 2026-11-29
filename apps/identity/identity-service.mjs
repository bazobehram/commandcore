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
const allowedClients = new Set((process.env.COMMANDCORE_IDENTITY_CIMD_CLIENTS ?? '').split(',').map(x => x.trim()).filter(Boolean));
for (const client of allowedClients) {
  const url = new URL(client);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.href !== client) throw Error('invalid CIMD client allowlist URL');
}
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
      allowDynamicClientRegistration: mode === 'register-panel', allowUnauthenticatedClientRegistration: false,
      validateInitialAccessToken: ({ initialAccessToken }) => mode === 'register-panel' && same(initialAccessToken, enrollment) ? {} : false,
      clientRegistrationDefaultScopes: scopes, clientRegistrationAllowedScopes: scopes, clientRegistrationRequirePKCE: true,
      resourcePrivileges: async () => false, clientPrivileges: async () => false,
      grantTypes: ['authorization_code', 'refresh_token'], refreshTokenReuseInterval: 0,
    }),
    ...(allowedClients.size ? [cimd({
      fetchClientMetadataResource, metadataProfile: 'mcp-2026-07-28',
      isMetadataDocumentUrlAllowed: url => allowedClients.has(url),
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
  const loginHtml = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CommandCore sign in</title><link rel="stylesheet" href="/identity/style.css"><main><h1>CommandCore</h1><p>Sign in to your account.</p><form id="login"><label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button type="submit">Sign in</button></form>' +
    (google ? '<button type="button" id="google">Continue with Google</button>' : '') +
    '<p id="status" role="status"></p><a href="/auth/login">Restart sign-in</a></main><script src="/identity/login.js" defer></script></html>';
  const consentHtml = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CommandCore authorization</title><link rel="stylesheet" href="/identity/style.css"><main><h1>Authorize access</h1><p>Client: <span id="client"></span></p><p>Requested access: <span id="scopes"></span></p><p>This permits the client to request operations on devices you authorize. Device grants and local permission limits still apply.</p><button id="allow">Authorize</button> <button id="deny">Deny</button><p id="status" role="status"></p></main><script src="/identity/consent.js" defer></script></html>';
  const loginJs = `const status=document.querySelector('#status');
function follow(data,social=false){const u=new URL(data.url,location.origin);if(u.protocol!=='https:'||u.username||u.password||(social&&u.hostname!=='accounts.google.com'))throw Error();location.assign(u.href)}
async function post(path,body,social=false){try{const r=await fetch('/identity/api'+path,{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({...body,oauth_query:location.search.slice(1)})});const j=await r.json();if(!r.ok||!j.url)throw Error();follow(j,social)}catch{status.textContent='Sign-in failed. Restart the authorization.'}}
document.querySelector('#login').addEventListener('submit',e=>{e.preventDefault();const f=new FormData(e.target);post('/sign-in/email',{email:f.get('email'),password:f.get('password')})});
document.querySelector('#google')?.addEventListener('click',()=>post('/sign-in/social',{provider:'google',callbackURL:location.origin+'/auth/login'},true));`;
  const consentJs = `const p=new URLSearchParams(location.search);document.querySelector('#client').textContent=p.get('client_id')||'';document.querySelector('#scopes').textContent=p.get('scope')||'';for(const [id,accept] of [['allow',true],['deny',false]])document.querySelector('#'+id).addEventListener('click',async()=>{try{const r=await fetch('/identity/api/oauth2/consent',{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({accept,oauth_query:location.search.slice(1)})});const j=await r.json();if(!r.ok||!j.url)throw Error();const u=new URL(j.url,location.origin);if(u.protocol!=='https:'||u.username||u.password)throw Error();location.assign(u.href)}catch{document.querySelector('#status').textContent='Authorization failed. Start again.'}});`;
  const css = 'body{font:16px system-ui;margin:0;background:#f4f5f6;color:#17212a}main{max-width:460px;margin:10vh auto;padding:2rem;background:white;border:1px solid #d5dadd;border-radius:14px}label{display:block;margin:1rem 0}input{display:block;width:100%;box-sizing:border-box;padding:.65rem;margin-top:.4rem}button{padding:.7rem 1.2rem;cursor:pointer}span{overflow-wrap:anywhere}';
  const handler = toNodeHandler(auth);
  function send(res, status, type, body) {
    res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" });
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
          '/identity/login.js': ['text/javascript; charset=utf-8', loginJs], '/identity/consent.js': ['text/javascript; charset=utf-8', consentJs],
          '/identity/style.css': ['text/css', css],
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
      if (apiPath === '/sign-up/email' || apiPath === '/oauth2/register' ||
          apiPath.startsWith('/admin/') || /(?:create|update|delete|rotate)-client$/.test(apiPath)) return send(res, 404, 'text/plain', 'not found');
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
