/** Blocked Actions: the compact rule summary above "Recent". One row per
 *  rule (Count | Rule | Outcome | Tools | Agents | Last hit), most recent hit
 *  first, expanded in place one at a time; red only for Stopped. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');

function load() {
  const sandbox = {
    window: {}, console, encodeURIComponent,
    document: { createElement: () => ({ setAttribute() {}, addEventListener() {}, style: {}, innerHTML: '' }), head: { appendChild() {} }, getElementById: () => null },
    ObsTabs: { isExternalTool: () => false },
  };
  vm.runInNewContext(read('js/components/feedback-mark.js'), sandbox);
  vm.runInNewContext(read('js/pages/blocked-ledger.js') + '\nwindow.BL = BlockedLedgerPage;', sandbox);
  sandbox.window.BL._state.counts = {};
  return sandbox.window.BL;
}

const STOP = { reason: 'sv.action.private_key_read (stop): reads a private key', rule_id: 'sv.action.private_key_read',
  rule_title: 'Private key read', rule_reason: 'reads a private key', rule_effect: 'stop', count: 2, tools: 2, agents: 2,
  tool_names: 'Bash,Read', last_at: '2026-12-03 10:00:00' };
const HOLD = { reason: 'sv.action.force_push_protected (hold): rewrites a shared branch', rule_id: 'sv.action.force_push_protected',
  rule_title: 'Shared branch rewrite', rule_reason: 'rewrites a shared branch', rule_effect: 'hold', count: 1, tools: 1, agents: 1,
  tool_names: 'Bash', last_at: '2026-12-03 12:00:00' };
const SEQ = { reason: 'Credential, then network: held. Read a credential file, then made a network call.', count: 2, tools: 1, agents: 2,
  tool_names: 'sv.call_rule:cred_then_net', last_at: '2026-12-03 11:00:00' };
const PLAIN = { reason: 'No decision within 5 minutes', count: 1, tools: 1, agents: 1, tool_names: 'decision.timeout_deny', last_at: '2026-12-02 09:00:00' };
const text = (html) => html.replace(/<[^>]+>/g, ' ');

test('header and six fields per row, most recent hit first', () => {
  const BL = load();
  const html = BL._rulesHtml([STOP, HOLD, SEQ, PLAIN], 6, null);
  const head = html.match(/<div class="bl-rules-head"[^>]*>([\s\S]*?)<\/div>/);
  assert.ok(head, 'column header');
  assert.deepStrictEqual(text(head[1]).trim().split(/\s+/).join(' '), 'Count Rule Outcome Tools Agents Last hit');
  const order = ['Shared branch rewrite', 'Credential, then network', 'Private key read', 'No decision within 5 minutes'].map((t) => html.indexOf(t));
  assert.deepStrictEqual(order.slice().sort((a, b) => a - b), order, 'sorted by last hit, newest first');
  const row = BL._ruleHtml(STOP, 6, false);
  assert.match(row, /class="bl-rule-count is-stopped"[\s\S]*<b>2<\/b>/);
  assert.match(row, /class="bl-rule-share" title="33% of blocks"/);
  assert.match(row, /class="bl-rule-title">Private key read</);
  assert.match(row, /class="bl-tag is-stopped">Stopped</);
  assert.match(row, /class="bl-rule-tools"><span class="bl-chip">Bash<\/span><span class="bl-chip">Read<\/span>/);
  assert.match(row, /class="bl-rule-agents">2</);
  assert.match(row, /class="bl-rule-when">/);
  assert.doesNotMatch(text(row), /%|reads a private key/, 'no percentage text and no reason while closed');
});

test('outcome tags come from the recorded outcome only; red only for Stopped', () => {
  const BL = load();
  const held = BL._ruleHtml(HOLD, 6, false);
  assert.match(held, /class="bl-tag is-held">Held</);
  assert.match(held, /class="bl-rule-count"/);
  assert.doesNotMatch(held, /is-stopped/);
  assert.match(BL._ruleHtml(SEQ, 6, false), /class="bl-tag is-held">Held</);
  assert.doesNotMatch(BL._ruleHtml({ reason: 'deny shell', count: 1, tools: 1, agents: 1, tool_names: 'Bash' }, 6, false), /bl-tag/, 'nothing recorded, nothing shown');
  const mixed = BL._ruleHtml(Object.assign({}, HOLD, { outcomes: ['hold', 'stop'] }), 6, false);
  assert.match(mixed, /is-held">Held<[\s\S]*is-stopped">Stopped</);
  const src = read('js/pages/blocked-ledger.js');
  const rule = (sel) => (src.match(new RegExp(sel.replace(/\./g, '\\.') + ' \\{[^}]*\\}')) || [''])[0];
  assert.match(rule('.bl-tag.is-stopped'), /#ef4444/);
  assert.match(rule('.bl-rule-count.is-stopped'), /#ef4444/);
  assert.doesNotMatch(rule('.bl-tag.is-held'), /#ef4444|--error|--danger/);
  assert.doesNotMatch(rule('.bl-rule-count'), /#ef4444/);
});

test('a decision timeout row: no rule id as a tool, outcome from its recorded deny', () => {
  const BL = load();
  // Recorded as tool sv.decision, function decision.timeout_deny, action block:
  // the request was closed as denied, the call did not run (Recent: Stopped).
  const row = BL._ruleHtml(PLAIN, 6, false);
  assert.match(row, /class="bl-rule-tools"><\/span>/, 'no tool recorded: empty cell');
  assert.doesNotMatch(row, /decision\.timeout_deny/);
  assert.match(row, /class="bl-tag is-stopped">Stopped</);
  const open = BL._ruleHtml(PLAIN, 6, true);
  assert.doesNotMatch(open, /decision\.timeout_deny/);
  // Never a rule or decision id in Tools, for any row; real tools stay.
  const mixed = BL._ruleHtml(Object.assign({}, HOLD, { tool_names: 'Bash,sv.action.x,decision.deny,cred_then_net,sv.call_rule:outside_then_reach' }), 6, false);
  assert.match(mixed, /class="bl-rule-tools"><span class="bl-chip">Bash<\/span><\/span>/);
  // A person's deny is recorded the same way; a later decision word is not assumed.
  assert.doesNotMatch(BL._ruleHtml(Object.assign({}, PLAIN, { tool_names: 'decision.release' }), 6, false), /bl-tag/);
});

test('tools: at most three chips, then +N; values escaped', () => {
  const BL = load();
  const row = BL._ruleHtml(Object.assign({}, HOLD, { tool_names: 'A,B,C,D,E', rule_title: 'T <img src=x>' }), 6, false);
  assert.match(row, /<span class="bl-chip">C<\/span><span class="bl-chip more">\+2<\/span>/);
  assert.doesNotMatch(row, /<span class="bl-chip">D</);
  assert.ok(row.includes('T &lt;img src=x&gt;'));
});

test('expanded row: the reason and everything the old card showed', () => {
  const BL = load();
  const open = BL._ruleHtml(STOP, 6, true);
  assert.match(open, /aria-expanded="true"/);
  assert.match(open, /reads a private key/);
  assert.match(open, /33% of blocks/);
  assert.match(open, /2 tools/);
  assert.match(open, /2 agents/);
  assert.match(open, /data-bl-drill[^>]*>View the blocked runs in Traces</);
  assert.match(BL._ruleHtml(STOP, 6, false), /role="button" tabindex="0" aria-expanded="false"/);
});

test('one row open at a time; click and Enter/Space toggle', () => {
  const BL = load();
  assert.strictEqual(BL._nextOpen(null, 'a'), 'a');
  assert.strictEqual(BL._nextOpen('a', 'b'), 'b');
  assert.strictEqual(BL._nextOpen('a', 'a'), null);
  const row = { dataset: { key: 'k1' } };
  const ev = (extra) => Object.assign({ target: { closest: (s) => (s === '.bl-rule-row' ? row : null) }, preventDefault() { this.prevented = true; } }, extra);
  assert.strictEqual(BL._ruleKeyFor(ev({ type: 'click' })), 'k1');
  const enter = ev({ type: 'keydown', key: 'Enter' });
  assert.strictEqual(BL._ruleKeyFor(enter), 'k1');
  assert.ok(enter.prevented);
  assert.strictEqual(BL._ruleKeyFor(ev({ type: 'keydown', key: ' ' })), 'k1');
  assert.strictEqual(BL._ruleKeyFor(ev({ type: 'keydown', key: 'a' })), null);
  const inDetail = { type: 'click', target: { closest: () => null } };
  assert.strictEqual(BL._ruleKeyFor(inDetail), null);
  // Only the open row carries its detail.
  const html = BL._rulesHtml([STOP, HOLD], 3, BL._ruleKey(STOP));
  assert.strictEqual((html.match(/aria-expanded="true"/g) || []).length, 1);
  assert.strictEqual((html.match(/class="bl-rule-detail"/g) || []).length, 1);
});

test('compact rows and a narrow layout', () => {
  const src = read('js/pages/blocked-ledger.js');
  assert.match(src, /\.bl-rule-row \{[^}]*min-height:36px/);
  assert.match(src, /@media \(max-width: 640px\) \{[\s\S]*\.bl-rule-row \{[^}]*grid-template-columns/);
  assert.match(src, /\.bl-rule-row:focus-visible \{[^}]*outline/);
  assert.doesNotMatch(src, /bl-reason-bar/, 'no full-width bar');
  assert.doesNotMatch(src.slice(src.indexOf('// --- Rule summary'), src.indexOf('_reasonCard(r, total, open)')), /—/);
  assert.match(read('index.html'), /\/js\/pages\/blocked-ledger\.js\?v=12"/);
});
