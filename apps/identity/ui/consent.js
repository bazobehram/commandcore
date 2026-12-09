try{if(typeof document!=='undefined'&&document.documentElement&&typeof localStorage!=='undefined'){const t=localStorage.getItem('cc-theme');if(t==='dark'||t==='light')document.documentElement.dataset.theme=t;}}catch{}
'use strict';
const params = new URLSearchParams(location.search);
const statusNode = document.querySelector('#status');
const allow = document.querySelector('#allow');
const deny = document.querySelector('#deny');
document.querySelector('#client').textContent = params.get('client_id') || 'Unknown application';
document.querySelector('#scopes').textContent = (params.get('scope') || 'No scopes requested').replace(/\s+/g, ' ').trim();

function setError() {
  statusNode.textContent = 'Could not complete this request. Restart the connection from CommandCore.';
  statusNode.classList.add('error');
}
function redirectTo(value) {
  const target = new URL(value, location.origin);
  if (target.protocol !== 'https:' || target.username || target.password) throw Error('Unsafe redirect');
  location.assign(target.href);
}
const hasSignedRequest = params.has('sig') && params.has('client_id');
if (!hasSignedRequest) {
  allow.disabled = true;
  deny.disabled = true;
  setError();
}
for (const [button, accepted] of [[allow, true], [deny, false]]) {
  button.addEventListener('click', async () => {
    if (!hasSignedRequest) return;
    allow.disabled = true;
    deny.disabled = true;
    statusNode.textContent = 'Saving your choice…';
    try {
      const response = await fetch('/identity/api/oauth2/consent', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: JSON.stringify({ accept: accepted, oauth_query: location.search.slice(1) })
      });
      const data = await response.json();
      if (!response.ok || !data.url) throw Error('Invalid response');
      redirectTo(data.url);
    } catch {
      setError();
      allow.disabled = false;
      deny.disabled = false;
    }
  });
}
