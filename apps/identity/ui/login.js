try{if(typeof document!=='undefined'&&document.documentElement&&typeof localStorage!=='undefined'){const t=localStorage.getItem('cc-theme');if(t==='dark'||t==='light')document.documentElement.dataset.theme=t;}}catch{}
'use strict';
const statusNode = document.querySelector('#status');
const googleButton = document.querySelector('#google');
const emailButton = document.querySelector('#email-submit');
const emailForm = document.querySelector('#login');
let pending = false;

function signedOAuthQuery() {
  const params = new URLSearchParams(location.search);
  // A tracking parameter such as utm_source MUST NOT be sent as oauth_query:
  // Better Auth validates oauth_query as an internally signed authorization.
  return params.has('sig') && params.has('client_id') ? location.search.slice(1) : '';
}

function completionURL() {
  const url = new URL('/identity/complete', location.origin);
  const signed = signedOAuthQuery();
  if (signed) url.search = signed;
  return url.href;
}

function status(message, error) {
  statusNode.textContent = message;
  statusNode.classList.toggle('error', Boolean(error));
  statusNode.classList.toggle('success', !error && Boolean(message));
}

function busy(value) {
  pending = value;
  for (const button of [googleButton, emailButton]) {
    if (button) button.disabled = value;
  }
  document.querySelector('main').setAttribute('aria-busy', String(value));
}

const BLOCKED_SCHEMES = new Set(['javascript:','data:','vbscript:','file:','blob:','about:','mailto:','tel:','ws:','wss:','ftp:']);
function isAllowedRedirect(target) {
  if (target.username || target.password) return false;
  if (target.protocol === 'https:') return true;
  if (target.protocol === 'http:') {
    return target.hostname === 'localhost' || target.hostname === '127.0.0.1' || target.hostname === '[::1]';
  }
  return !BLOCKED_SCHEMES.has(target.protocol);
}
function follow(url, googleOnly) {
  const target = new URL(url, location.origin);
  if (googleOnly) {
    if (target.protocol !== 'https:' || target.username || target.password || target.hostname !== 'accounts.google.com') {
      throw Error('Unexpected Google identity endpoint');
    }
  } else if (!isAllowedRedirect(target)) {
    throw Error('Invalid redirect');
  }
  location.assign(target.href);
}

async function signIn(path, body, googleOnly) {
  if (pending) return;
  busy(true);
  status(googleOnly ? 'Connecting to Google…' : 'Signing in…', false);
  try {
    const oauthQuery = signedOAuthQuery();
    const payload = oauthQuery ? { ...body, oauth_query: oauthQuery } : body;
    const response = await fetch('/identity/api' + path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      cache: 'no-store',
      body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!response.ok) throw Error('Sign-in request was rejected');
    if (typeof data.url === 'string' && data.url) {
      follow(data.url, googleOnly);
      return;
    }
    if (googleOnly) throw Error('Google URL missing');
    // Email login may return a session object instead of a redirect URL.
    location.assign(completionURL());
  } catch {
    status('Could not start sign in. Please try again.', true);
    busy(false);
  }
}

googleButton?.addEventListener('click', () => signIn(
  '/sign-in/social',
  { provider: 'google', callbackURL: completionURL(), additionalParams: { prompt: 'select_account' } },
  true
));
emailForm?.addEventListener('submit', event => {
  event.preventDefault();
  const form = new FormData(emailForm);
  signIn('/sign-in/email', { email: form.get('email'), password: form.get('password') }, false);
});
