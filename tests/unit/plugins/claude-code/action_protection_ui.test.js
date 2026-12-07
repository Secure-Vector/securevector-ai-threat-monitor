// SPDX-License-Identifier: Apache-2.0
'use strict';

// B8: Settings has a toggle for action_protection_enabled (one title, one
// short line, the control) written through PUT /api/settings, which requires
// a person in the app. The Blocked Actions ledger shows an action-rule block
// with its rule title and reason.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.resolve(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (p) => fs.readFileSync(path.join(WEB, p), 'utf8');

function methodBody(src, sig) {
  const start = src.indexOf(sig);
  assert.ok(start > 0, `missing ${sig}`);
  let depth = 0;
  for (let i = src.indexOf('{', start); i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}' && --depth === 0) return src.slice(start, i + 1);
  }
  return src.slice(start);
}

test('settings: action protection toggle, short copy, through updateSettings', () => {
  const src = read('js/pages/settings.js');
  assert.match(src, /this\.renderActionProtectionToggle\(/);
  const body = methodBody(src, 'renderActionProtectionToggle(container) {');
  assert.match(body, /API\.updateSettings\(\{ action_protection_enabled: enabled \}\)/);
  assert.match(body, /this\.generalSettings\.action_protection_enabled !== false/);
  assert.match(body, /checkbox\.checked = !enabled/); // reverts on a refused change
  assert.doesNotMatch(body, /—/);
  assert.doesNotMatch(body, /firewall/i);
  const sub = src.match(/_subBlock\(advCardBody, 'Risky actions', '([^']+)'\)/);
  assert.ok(sub, 'one titled block with one line');
  assert.ok(sub[1].split(' ').length <= 12, sub[1]);
  assert.doesNotMatch(sub[1], /—/);
});

test('settings: one line says when command blocks matter most', () => {
  const src = read('js/pages/settings.js');
  const body = methodBody(src, 'renderActionProtectionToggle(container) {');
  const note = body.match(/note\.textContent = '([^']+)'/);
  assert.ok(note, 'a note beside the toggle');
  assert.match(note[1], /unattended or with auto-approve/);
  assert.ok(note[1].split(' ').length <= 12, note[1]);
  assert.equal((src.match(/auto-approve/g) || []).length, 1, 'stated once on the page');
});

test('settings route: the setting change needs a person in the app', () => {
  const py = fs.readFileSync(path.resolve(WEB, '..', '..', 'server', 'routes', 'cloud_settings.py'), 'utf8');
  const put = py.slice(py.indexOf('@router.put("/settings"'), py.indexOf('updates["action_protection_enabled"]'));
  assert.match(put, /await decisions\.require_person\(http_request, x_sv_ui_token\)/);
});

test('index.html pins the changed scripts at their new versions', () => {
  const html = read('index.html');
  assert.match(html, /js\/pages\/settings\.js\?v=39"/);
  assert.match(html, /js\/pages\/blocked-ledger\.js\?v=12"/);
});

test('ledger: an action-rule block reads as the rule title and reason', () => {
  const window = {};
  const sandbox = { window, document: { createElement: () => ({ setAttribute() {}, addEventListener() {}, style: {} }) }, console };
  vm.runInNewContext(read('js/pages/blocked-ledger.js'), sandbox);
  const page = window.BlockedLedgerPage;
  const card = page._reasonCard({
    reason: 'sv.action.private_key_read (hold): reads a private key file', count: 2, tools: 1, agents: 1,
    tool_names: 'Read', last_at: null, rule_id: 'sv.action.private_key_read', rule_title: 'Private key read',
    rule_reason: 'reads a private key file', rule_effect: 'hold',
  }, 4, true); // expanded: the reason shows only in an open row
  assert.match(card.innerHTML, /Private key read/);
  assert.match(card.innerHTML, /reads a private key file/);
  assert.match(card.innerHTML, /Held/);
  assert.doesNotMatch(card.innerHTML, /sv\.action\.private_key_read/);
  const plain = page._reasonCard({ reason: 'deny shell', count: 1, tools: 1, agents: 1, tool_names: 'Bash' }, 1);
  assert.match(plain.innerHTML, /deny shell/);
});
