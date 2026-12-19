try{if(typeof document!=='undefined'&&document.documentElement&&typeof localStorage!=='undefined'){const t=localStorage.getItem('cc-theme');if(t==='dark'||t==='light')document.documentElement.dataset.theme=t;}}catch{}
'use strict';
const title = document.querySelector('#finish-title');
const message = document.querySelector('#finish-message');
const statusNode = document.querySelector('#status');
const action = document.querySelector('#finish-action');
const parameters = new URLSearchParams(location.search);

const BLOCKED_SCHEMES = new Set(['javascript:','data:','vbscript:','file:','blob:','about:','mailto:','tel:','ws:','wss:','ftp:']);
function isAllowedRedirect(target) {
  if (target.username || target.password) return false;
  if (target.protocol === 'https:') return true;
  if (target.protocol === 'http:') {
    return target.hostname === 'localhost' || target.hostname === '127.0.0.1' || target.hostname === '[::1]';
  }
  return !BLOCKED_SCHEMES.has(target.protocol);
}
function redirectTo(value) {
  const target = new URL(value, location.origin);
  if (!isAllowedRedirect(target)) throw Error('Unsafe redirect');
  location.assign(target.href);
}

async function finish() {
  try {
    const response = await fetch('/identity/api/get-session', {
      credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' }
    });
    if (!response.ok) throw Error('Session check failed');
    const session = await response.json();
    if (!session?.user?.id || !session?.session?.id) throw Error('No authenticated session');
    // OAuth clients (Workspace, ChatGPT) must resume the originally signed
    // request. Do not infer it from arbitrary URL query parameters.
    if (parameters.has('sig') && parameters.has('client_id')) {
      title.textContent = 'Continuing securely…';
      message.textContent = 'Returning to the application that requested access.';
      const result = await fetch('/identity/api/oauth2/continue', {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: JSON.stringify({ oauth_query: location.search.slice(1), postLogin: true })
      });
      const data = await result.json();
      if (!result.ok || !data.url) throw Error('OAuth continuation failed');
      // A forced reauthentication must go through the provider's sign-in
      // hook. Avoid an automatic bounce when the provider requests it again.
      const next = new URL(data.url, location.origin);
      if (next.origin === location.origin && next.pathname === '/identity/login') {
        title.textContent = 'Sign in again to connect';
        message.textContent = 'The application requires a fresh sign-in.';
        action.textContent = 'Continue to sign in';
        action.href = next.href;
        action.classList.remove('hidden');
        return;
      }
      redirectTo(data.url);
      return;
    }
    title.textContent = 'You’re signed in.';
    message.textContent = 'Your CommandCore identity is ready. Device permissions stay under your control in CommandCore.';
    statusNode.textContent = 'Google account verified';
    statusNode.classList.add('success');
    action.classList.remove('hidden');
  } catch {
    title.textContent = 'Sign-in not confirmed';
    message.textContent = 'We could not verify your session. Start a new sign-in to continue.';
    action.textContent = 'Try signing in again';
    if (parameters.has('sig') && parameters.has('client_id')) {
      message.textContent = 'Return to the requesting application and start a new connection.';
      statusNode.textContent = '';
      action.classList.add('hidden');
      return;
    }
    action.href = '/identity/login';
    action.classList.remove('hidden');
    statusNode.textContent = '';
  }
}
finish();
