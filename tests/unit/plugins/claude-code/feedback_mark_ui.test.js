/** "Was this right?" marks: Right / Wrong controls on detections, blocks and
 * holds, and the per-rule "N wrong of M marked" count
 * (js/components/feedback-mark.js and the pages that use it). */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');

function load(fetchImpl) {
  const calls = [];
  const sandbox = {
    window: {},
    fetch: async (url, init) => {
      calls.push([url, (init && init.method) || 'GET', init && init.body ? JSON.parse(init.body) : null]);
      return fetchImpl ? fetchImpl(url, init) : { ok: true, json: async () => ({}) };
    },
    encodeURIComponent,
  };
  vm.runInNewContext(read('js/components/feedback-mark.js'), sandbox);
  return { F: sandbox.window.FeedbackMark, calls };
}

test('controls: Right and Wrong, selected state shown, neutral, text escaped', () => {
  const { F } = load();
  const none = F.html('detection', 'abc', null);
  assert.match(none, />Right</);
  assert.match(none, />Wrong</);
  assert.match(none, /aria-pressed="false"[^>]*>Right</);
  const wrong = F.html('block', '12', 'wrong');
  assert.match(wrong, /aria-pressed="true"[^>]*>Wrong</);
  assert.match(wrong, /aria-pressed="false"[^>]*>Right</);
  const evil = F.html('detection', '"><img src=x onerror=1>', null);
  assert.doesNotMatch(evil, /<img/);
  assert.match(evil, /&quot;&gt;&lt;img/);
});

test('click sets a mark; clicking the selected one clears it', async () => {
  const { F, calls } = load();
  assert.strictEqual(await F.toggle('detection', 'a1', null, 'wrong'), 'wrong');
  assert.deepStrictEqual(calls[0], ['/api/feedback/marks', 'PUT', { item_kind: 'detection', item_id: 'a1', verdict: 'wrong' }]);
  assert.strictEqual(await F.toggle('detection', 'a1', 'wrong', 'right'), 'right');
  assert.strictEqual(calls[1][1], 'PUT');
  assert.strictEqual(await F.toggle('block', '7', 'right', 'right'), null);
  assert.deepStrictEqual(calls[2], ['/api/feedback/marks/block/7', 'DELETE', null]);
});

test('a refused write keeps the previous mark', async () => {
  const { F } = load(() => ({ ok: false, json: async () => ({}) }));
  assert.strictEqual(await F.toggle('detection', 'a1', 'right', 'wrong'), 'right');
});

test('rule count: "N wrong of M marked", only when something is marked', () => {
  const { F } = load();
  assert.strictEqual(F.countText({ wrong: 2, total: 3 }), '2 wrong of 3 marked');
  assert.strictEqual(F.countText({ wrong: 0, total: 0 }), '');
  assert.strictEqual(F.countText(null), '');
  const counts = F.indexCounts([{ rule_id: 'r1', right: 1, wrong: 2, total: 3 }]);
  assert.strictEqual(F.countHtml(counts, 'r1').includes('2 wrong of 3 marked'), true);
  assert.strictEqual(F.countHtml(counts, 'other'), '');
  assert.doesNotMatch(F.countHtml({ '<b>': { wrong: 1, total: 1 } }, '<b>'), /<b>/);
});

test('copy rules: plain words, no em dash, never "firewall", no colour on the controls', () => {
  const src = read('js/components/feedback-mark.js');
  assert.doesNotMatch(src, /—/);
  assert.doesNotMatch(src, /firewall/i);
  assert.doesNotMatch(src, /#ef4444|#22c55e|var\(--(danger|success|error)/);
});

test('pages use the marks: Threats rows, Blocked Actions list, Rules counts', () => {
  assert.match(read('js/pages/threats.js'), /FeedbackMark\.html\('detection'/);
  const bl = read('js/pages/blocked-ledger.js');
  assert.match(bl, /\/api\/feedback\/recent-blocks/);
  assert.match(bl, /FeedbackMark\.html\(/);
  assert.match(bl, /FeedbackMark\.countHtml\(/);
  assert.match(read('js/pages/rules.js'), /FeedbackMark\.countHtml\(/);
  for (const f of ['js/pages/threats.js', 'js/pages/blocked-ledger.js', 'js/pages/rules.js']) {
    assert.doesNotMatch(read(f).split('FeedbackMark').slice(1).join(''), /—.*FeedbackMark/);
  }
});

test('round 2: one control for a false positive on the Threats page', () => {
  const src = read('js/pages/threats.js');
  assert.doesNotMatch(src, /Dismiss as false positive/);
  assert.doesNotMatch(src, /setThreatDisposition\(/);
  // The detail view uses the same Right / Wrong control as the row.
  assert.ok((src.match(/FeedbackMark\.html\('detection'/g) || []).length >= 2);
  // A change reloads so the "Dismissed FP" chip follows the mark.
  assert.match(src, /FeedbackMark\.bind\(el, \(\) => self\.loadData\(\)\)/);
  assert.match(src, /FeedbackMark\.bind\(dispBtn, \(\) => \{ SideDrawer\.close\(\); this\.loadData\(\); \}\)/);
});

test('round 2: sequence rules are found from the reason text', () => {
  const { F } = load();
  assert.strictEqual(F.ruleForReason({ reason: 'Credential, then network: held. Why.' }), 'cred_then_net');
  assert.strictEqual(F.ruleForReason({ reason: 'Outside content, then credential or network: held. x' }), 'outside_then_reach');
  assert.strictEqual(F.ruleForReason({ reason: 'deny shell', rule_id: 'sv.action.x' }), 'sv.action.x');
  assert.strictEqual(F.ruleForReason({ reason: 'deny shell' }), null);
});

test('round 2: counts where tool-permission and sequence rules are listed', () => {
  const bl = read('js/pages/blocked-ledger.js');
  assert.match(bl, /FeedbackMark\.ruleForReason\(r\)/);
  assert.match(bl, /FeedbackMark\.countHtml\(this\._state\.counts, t\.tool_id\)/);
  assert.match(read('js/pages/tool-permissions.js'), /FeedbackMark\.countHtml\(counts, row\.dataset\.toolId\)/);
  assert.match(read('index.html'), /\/js\/pages\/tool-permissions\.js\?v=92"/);
});

function loadLedger() {
  const sandbox = {
    window: {}, console, encodeURIComponent,
    document: { createElement: () => ({ setAttribute() {}, addEventListener() {}, innerHTML: '' }), head: { appendChild() {} }, getElementById: () => null },
    ObsTabs: { isExternalTool: () => false },
  };
  vm.runInNewContext(read('js/components/feedback-mark.js'), sandbox);
  vm.runInNewContext(read('js/pages/blocked-ledger.js') + '\nwindow.BL = BlockedLedgerPage;', sandbox);
  sandbox.window.BL._state.counts = {};
  return sandbox.window;
}

test('sequence rules read as their title, never as a raw id or a tool', () => {
  const w = loadLedger();
  const F = w.FeedbackMark;
  assert.strictEqual(F.sequenceTitle('cred_then_net'), 'Credential, then network');
  assert.strictEqual(F.sequenceTitle('sv.call_rule:cred_then_net'), 'Credential, then network');
  assert.strictEqual(F.sequenceTitle('Bash'), null);
  const BL = w.BL;
  const row = BL._recentRow({ item_kind: 'hold', item_id: '1', function_name: 'cred_then_net', rule_id: 'cred_then_net', called_at: null });
  assert.ok(row.innerHTML.includes('Credential, then network'), row.innerHTML);
  assert.ok(!row.innerHTML.includes('>cred_then_net<'), row.innerHTML);
  const other = BL._recentRow({ item_kind: 'block', item_id: '2', function_name: 'Bash', rule_id: 'sv.action.x', called_at: null });
  assert.ok(other.innerHTML.includes('>Bash<') && other.innerHTML.includes('sv.action.x'));
  const tools = BL._toolsOnly([
    { tool_id: 'bash', function_name: 'Bash', count: 5 },
    { tool_id: 'sv.call_rule', function_name: 'cred_then_net', count: 1 },
    { tool_id: 'outside_then_reach', function_name: 'outside_then_reach', count: 1 },
  ]);
  assert.deepStrictEqual(tools.map((t) => t.function_name), ['Bash']);
  const card = BL._reasonCard({ reason: 'Credential, then network: held. Why.', count: 1, tools: 1, agents: 1, tool_names: 'sv.call_rule:cred_then_net,Bash' }, 1);
  assert.ok(!card.innerHTML.includes('>cred_then_net<'), card.innerHTML);
  assert.ok(card.innerHTML.includes('>Bash<'));
  // One mapping, in the component; the page does not keep its own copy.
  assert.doesNotMatch(read('js/pages/blocked-ledger.js'), /'Credential, then network'/);
});

test('Recent chips read as the rule title the grouped cards use; raw id in the tooltip', () => {
  const w = loadLedger();
  const BL = w.BL;
  // The grouped cards' own data is the one id-to-title source.
  BL._state.data = { by_reason: [
    { reason: 'sv.action.guard_config_write (hold): changes Guard settings', rule_id: 'sv.action.guard_config_write', rule_title: 'Guard setup change', rule_effect: 'hold' },
    { reason: 'sv.action.x (stop): <b>', rule_id: 'sv.action.x', rule_title: 'Odd <title> "q"', rule_effect: 'stop' },
    { reason: 'No decision within 5 minutes', count: 3 },
  ] };
  const row = BL._recentRow({ item_kind: 'hold', item_id: '1', function_name: 'Write', rule_id: 'sv.action.guard_config_write', called_at: null });
  assert.match(row.innerHTML, /<span class="bl-tool-kind is-title" title="sv\.action\.guard_config_write">Guard setup change<\/span>/);
  assert.ok(row.innerHTML.includes('>Write<'));
  const esc = BL._recentRow({ item_kind: 'block', item_id: '2', function_name: 'Bash', rule_id: 'sv.action.x', called_at: null });
  assert.ok(esc.innerHTML.includes('Odd &lt;title&gt; &quot;q&quot;'), esc.innerHTML);
  // A decision timeout reads as the card's plain text, raw id in the tooltip.
  const dec = BL._recentRow({ item_kind: 'block', item_id: '3', function_name: 'decision.timeout_deny', rule_id: 'sv.decision', reason: 'No decision within 5 minutes', called_at: null });
  assert.match(dec.innerHTML, /<span class="bl-tool-name" title="decision\.timeout_deny">No decision within 5 minutes<\/span>/);
  assert.ok(!dec.innerHTML.includes('>sv.decision<') && !dec.innerHTML.includes('>decision.timeout_deny<'), dec.innerHTML);
  // Unknown ids fall back to the id.
  const unk = BL._recentRow({ item_kind: 'block', item_id: '4', function_name: 'Bash', rule_id: 'sv.action.unknown', called_at: null });
  assert.ok(unk.innerHTML.includes('>sv.action.unknown<'), unk.innerHTML);
});

test('sequence-rule cards: bold title, one-line reason, tag from the recorded outcome', () => {
  const BL = loadLedger().BL;
  const action = BL._reasonText({ reason: 'x', rule_title: 'Shared branch rewrite', rule_reason: 'Rewrites a shared branch.', rule_effect: 'hold' });
  const held = BL._reasonText({ reason: 'Credential, then network: held. Read a credential file, then made a network call.' });
  assert.strictEqual(held, '<b>Credential, then network</b>: Read a credential file, then made a network call. <span class="bl-chip">Held</span>');
  assert.match(action, /^<b>Shared branch rewrite<\/b>: Rewrites a shared branch\. <span class="bl-chip">Held<\/span>$/);
  // Any other recorded outcome: no tag is assumed.
  const would = BL._reasonText({ reason: 'Credential, then network: would have held. Why <x>.' });
  assert.ok(would.startsWith('<b>Credential, then network</b>: Why &lt;x&gt;.'), would);
  assert.doesNotMatch(would, /bl-chip/);
  assert.match(BL._reasonText({ reason: 'Outside content, then credential or network: stopped. Why.' }), /<span class="bl-chip">Stopped<\/span>$/);
  // Not a sequence rule: the reason text as it is.
  assert.strictEqual(BL._reasonText({ reason: 'deny <shell>' }), 'deny &lt;shell&gt;');
});

test('index loads the component before the pages, with bumped pins', () => {
  const html = read('index.html');
  const i = html.indexOf('/js/components/feedback-mark.js?v=');
  assert.ok(i > 0 && i < html.indexOf('/js/pages/threats.js?v='));
  assert.match(html, /\/js\/pages\/threats\.js\?v=325"/);
  assert.match(html, /\/js\/pages\/blocked-ledger\.js\?v=11"/);
  assert.match(html, /\/js\/pages\/rules\.js\?v=16"/);
  assert.match(html, /\/js\/api\.js\?v=352"/);
  assert.match(read('js/api.js'), /\\\/api\\\/feedback\\\/marks/);
});
