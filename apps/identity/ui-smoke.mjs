import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('./ui/login.js', import.meta.url), 'utf8');
const completion = readFileSync(new URL('./ui/complete.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('./ui/login.html', import.meta.url), 'utf8');
const stylesheet = readFileSync(new URL('./ui/style.css', import.meta.url), 'utf8');
const consent = readFileSync(new URL('./ui/consent.html', import.meta.url), 'utf8');

assert(html.includes('<!-- GOOGLE_BUTTON -->'));
assert(html.includes('Sign in with email instead'));
assert(html.includes('/brand/commandcore-mark.png'));
assert(!html.includes('action="/auth/login"'));
assert(consent.includes('Device permissions are managed separately in CommandCore.'));
assert(stylesheet.includes('@media(max-width:900px)'));
assert(source.includes("'/identity/complete'"));
assert(!source.includes("'/auth/login'"));
assert(completion.includes('/identity/api/oauth2/continue'));
assert(!completion.includes("location.origin+'/auth/login'"));

function fakeElement() {
  return {
    disabled: false, listener: null, textContent: '',
    classList: { toggle() {}, add() {}, remove() {} },
    setAttribute() {},
    addEventListener(name, handler) { this.listener = handler; },
  };
}
async function loginWithQuery(search) {
  const buttons = {
    '#status': fakeElement(),
    '#google': fakeElement(),
    '#email-submit': fakeElement(),
    '#login': fakeElement(),
    main: fakeElement(),
  };
  const calls = [];
  const redirects = [];
  const context = {
    document: { querySelector(selector) { return buttons[selector]; } },
    location: {
      search,
      origin: 'https://commandcore.app',
      assign(url) { redirects.push(url); }
    },
    URL, URLSearchParams,
    fetch: async (url, options) => {
      calls.push({ url, options });
      return { ok: true, json: async () => ({
        url: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=example'
      }) };
    }
  };
  runInNewContext(source, context, { filename: 'ui/login.js' });
  assert.equal(typeof buttons['#google'].listener, 'function');
  await buttons['#google'].listener();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/identity/api/sign-in/social');
  assert.equal(redirects.length, 1);
  assert(redirects[0].startsWith('https://accounts.google.com/'));
  return JSON.parse(calls[0].options.body);
}

const fromTracking = await loginWithQuery('?utm_source=chatgpt.com');
assert.equal(fromTracking.provider, 'google');
assert.equal(fromTracking.additionalParams.prompt, 'select_account');
assert.equal(fromTracking.callbackURL, 'https://commandcore.app/identity/complete');
assert.equal(Object.hasOwn(fromTracking, 'oauth_query'), false);

const fromClientWithNoSignature = await loginWithQuery('?client_id=test&state=some-state');
assert.equal(Object.hasOwn(fromClientWithNoSignature, 'oauth_query'), false);

const signed = '?client_id=panel-client&scope=openid&sig=server-signed-value&state=123';
const fromOAuth = await loginWithQuery(signed);
assert.equal(fromOAuth.oauth_query, signed.slice(1));
assert.equal(fromOAuth.callbackURL, 'https://commandcore.app/identity/complete' + signed);
console.log('IDENTITY_UI_FLOW_TESTS_PASS: tracking params ignored; Google callback stays in Better Auth; signed OAuth continuation preserved; accessible responsive UI');
