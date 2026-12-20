import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { JSDOM } from 'jsdom';

const css = readFileSync(new URL('../src/styles.scss', import.meta.url), 'utf8');
const template = readFileSync(new URL('../src/app/app.html', import.meta.url), 'utf8');
const fixture = `<app-root><div class="app-shell"><div class="brand"><span class="brand-wordmark">Command<span>Core</span></span></div><div class="welcome"><h1>Your devices, <em>in flow.</em></h1></div><div class="device-tile"><span class="tile-hardware-glyph" data-role="server"></span><div class="tile-bottom"><strong>Example</strong><span class="tile-permission">Access</span></div></div><div class="work-main"><h2>Machine overview</h2></div><div class="work-aside"><button class="side-foot">Full specifications</button></div><div class="detail-pane"><h2>Machine details</h2></div><div class="sheet"><h2>Add device</h2></div><div class="account-meta"><strong>Account</strong></div><div class="fleet-hub"><div class="hub-head"><img class="logo-light"><img class="logo-dark"></div></div></div></app-root>`;

test('dark workspace text has high contrast without account-card background or border', () => {
  const dom = new JSDOM(`<html data-theme="dark"><head><style>${css}</style></head><body>${fixture}</body></html>`);
  try {
    for (const selector of ['.brand-wordmark', '.welcome h1', '.tile-bottom strong', '.work-main h2', '.detail-pane h2', '.sheet h2']) {
      const style = dom.window.getComputedStyle(dom.window.document.querySelector(selector));
      assert.equal(style.color, 'rgb(244, 247, 255)', selector);
      assert.equal(style.backgroundColor, 'rgba(0, 0, 0, 0)', selector);
      assert.ok(!style.borderTopStyle || style.borderTopStyle === 'none' || style.borderTopWidth === '0px', selector);
    }
    const account = dom.window.getComputedStyle(dom.window.document.querySelector('.account-meta'));
    assert.equal(account.backgroundColor, 'rgb(18, 27, 45)');
    assert.equal(account.borderTopWidth, '1px');
    const glyph = dom.window.getComputedStyle(dom.window.document.querySelector('.tile-hardware-glyph'));
    assert.equal(glyph.backgroundColor, 'rgb(26, 39, 64)');
    const perm = dom.window.getComputedStyle(dom.window.document.querySelector('.tile-permission'));
    assert.equal(perm.backgroundColor, 'rgba(0, 0, 0, 0)');
    const foot = dom.window.getComputedStyle(dom.window.document.querySelector('.side-foot'));
    assert.equal(foot.backgroundColor, 'rgba(0, 0, 0, 0)');
  } finally { dom.window.close(); }
});

test('workspace branding has exactly three light/dark pairs and switches with the theme', () => {
  for (const theme of ['light', 'dark']) {
    assert.equal((template.match(new RegExp(`commandcore-mark-${theme}\\.png`, 'g')) || []).length, 9);
    assert.equal(template.includes('/brand/octopus-'), false);
    const image = readFileSync(new URL(`../public/brand/commandcore-mark-${theme}.png`, import.meta.url));
    assert.equal(image.readUInt32BE(16), 512);
    assert.equal(image.readUInt32BE(20), 512);
    const dom = new JSDOM(`<html data-theme="${theme}"><head><style>${css}</style></head><body>${fixture}</body></html>`);
    try {
      const style = (selector) => dom.window.getComputedStyle(dom.window.document.querySelector(selector));
      assert.notEqual(style(`.logo-${theme}`).display, 'none');
      assert.equal(style(`.logo-${theme === 'dark' ? 'light' : 'dark'}`).display, 'none');
      assert.equal(style('.hub-head').boxShadow, 'none');
      if (theme === 'light') assert.equal(style('.welcome h1').color, 'rgb(37, 52, 75)');
    } finally { dom.window.close(); }
  }
});
