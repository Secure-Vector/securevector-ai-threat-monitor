/** Response rungs UI: facts chip, summary row, Settings card. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');

function load() {
  const window = {};
  const sandbox = { window, document: {}, console };
  vm.runInNewContext(read('js/components/response-rungs.js') + '\nwindow.__R = ResponseRungs;', sandbox);
  return window.__R;
}

// Minimal DOM host: records innerHTML and hands out clickable stubs by selector.
function fakeHost() {
  const els = {};
  const host = {
    innerHTML: '',
    querySelector(sel) { return els[sel] || (els[sel] = { onclick: null, attrs: {}, hidden: false, textContent: '', getAttribute(k) { return this.attrs[k]; }, querySelector() { return { onclick: null }; } }); },
    querySelectorAll() { return []; },
  };
  return { host, els };
}

test('chip words and colours', () => {
  const R = load();
  assert.strictEqual(R.chipHtml({}), '');
  const cases = [
    [{ rung_word: 'observe', rung_mode: 'shadow' }, 'observe', 'is-observe'],
    [{ rung_word: 'flag', rung_mode: 'shadow' }, 'flag', 'is-flag'],
    [{ rung_word: 'step-up', rung_mode: 'active' }, 'step-up', 'is-stepup'],
    [{ rung_word: 'step-up', rung_mode: 'shadow' }, 'step-up, shadow', 'is-stepup-shadow'],
  ];
  for (const [t, word, cls] of cases) {
    const html = R.chipHtml(t);
    assert.ok(html.includes('>' + word + '<'), html);
    assert.ok(html.includes(cls), html);
  }
  const css = read('css/styles.css');
  assert.match(css, /\.terminals-task-rung\.is-flag[^{]*\{ color: var\(--warning/);
  assert.match(css, /\.terminals-task-rung\.is-stepup[^{]*\{ color: var\(--danger/);
});

test('terminals page puts the chip in the facts line and the row under Drift', () => {
  const src = read('js/pages/terminals.js');
  assert.doesNotMatch(src, /ResponseRungs\.chipHtml\(t\)/, 'the card carries one status line, not a rung chip');
  assert.ok(src.indexOf("row('Unusual activity'") < src.indexOf("row('Automatic actions'"));
});

test('summary row words, reasons and buttons', () => {
  const R = load();
  const d = R.summaryData({ word: 'step-up', rung: 3, mode: 'shadow', reasons: ['drift', 'deny'], would_ask: 3 });
  const html = R.summaryHtml(d, false);
  assert.match(html, /unusual activity, retried after a denial/);
  assert.match(html, /would need approval for 3 calls/);
  for (const a of ['data-rung-release', 'data-rung-notneeded', 'data-rung-stop']) assert.ok(html.includes(a), a);
  assert.ok(!R.summaryHtml(d, true).includes('data-rung-stop'));
  const flag = R.summaryHtml(R.summaryData({ word: 'flag', rung: 2, mode: 'shadow', reasons: ['config'] }), false);
  assert.match(flag, /config change/);
  assert.ok(!flag.includes('data-rung-stop'));
});

test('buttons call the right routes', async () => {
  const R = load();
  const calls = [];
  const api = {
    terminalsRungRelease: async (id) => { calls.push(['release', id]); return { word: 'observe', rung: 1, mode: 'shadow', reasons: [] }; },
    terminalsRungFeedback: async (id, f) => { calls.push(['feedback', id, f]); },
  };
  const { host, els } = fakeHost();
  const d = R.summaryData({ word: 'flag', rung: 2, mode: 'shadow', reasons: ['drift'] });
  R.wire(host, { id: 't1' }, d, api, async () => calls.push(['stop']));
  await els['[data-rung-release]'].onclick();
  await els['[data-rung-notneeded]'].onclick();
  await els['[data-rung-stop]'].onclick();
  assert.deepStrictEqual(calls, [['release', 't1'], ['feedback', 't1', 'not_needed'], ['stop']]);
});

test('API sends the UI token on rung writes', async () => {
  const src = read('js/api.js');
  const m = src.match(/async _terminalsUiWrite[\s\S]*?\n    \},\n/);
  assert.ok(m && m[0].includes("'X-SV-UI-Token': await this._getJitToken()"));
  assert.match(src, /rung\/release/);
  assert.match(src, /rung\/feedback/);
  assert.match(src, /\/api\/terminals\/rungs\/modes\/\$\{encodeURIComponent\(harness\)\}`, body/);
});

test('Turn on is disabled until shadow is complete', () => {
  const R = load();
  const base = { harness: 'claude-code', mode: 'shadow', sessions: 8, sessions_needed: 10, days: 5, days_needed: 7, unintended: 0, complete: false, early_ended: false, can_activate: false };
  const off = R.modeRowHtml(base);
  assert.match(off, /data-rung-on="claude-code" disabled/);
  assert.match(off, /8 of 10 sessions, 5 of 7 days, 0 marked not needed/);
  assert.doesNotMatch(off, /unintended/);
  assert.match(off, /data-rung-early/);
  assert.match(off, /data-rung-shadow/);
  const on = R.modeRowHtml(Object.assign({}, base, { complete: true, can_activate: true }));
  assert.ok(!/data-rung-on="claude-code" disabled/.test(on));
});

test('early-end confirm lists what shadow would have stepped up', () => {
  const R = load();
  const t = R.wouldHaveText({ count: 2, top_reasons: [{ signal: 'drift', sessions: 2 }] });
  assert.match(t, /2 sessions/);
  assert.match(t, /unusual activity \(2\)/);
});

test('no em dashes or banned words in the new UI strings', () => {
  const banned = /—|\bADR\b|firewall|Mission Control|GovRun/i;
  const src = read('js/components/response-rungs.js');
  assert.ok(!banned.test(src));
  const R = load();
  const html = R.summaryHtml(R.summaryData({ word: 'step-up', rung: 3, mode: 'active', reasons: ['drift'] }), false)
    + R.modeRowHtml({ harness: 'codex', mode: 'active', sessions: 10, sessions_needed: 10, days: 7, days_needed: 7, unintended: 0, complete: true, can_activate: true })
    + R.wouldHaveText({ count: 1, top_reasons: [] });
  assert.ok(!banned.test(html));
});

test('Stop session from a rung card sends origin rung', () => {
  const api = read('js/api.js');
  assert.match(api, /terminalsStopFromRung[\s\S]*?stop\?origin=rung/);
  assert.match(read('js/pages/terminals.js'), /terminalsStopFromRung \|\| API\.terminalsStop/);
});

test('Settings card uses plain words: Automatic actions, Test mode (logs only in the title), On', () => {
  const R = load();
  const base = { harness: 'codex', mode: 'shadow', sessions: 1, sessions_needed: 10, days: 1, days_needed: 7, unintended: 0, complete: false, early_ended: false, can_activate: false };
  assert.match(R.modeRowHtml(base), /rung-mode-state" title="Test mode logs only">Test mode</);
  assert.match(R.modeRowHtml(Object.assign({}, base, { can_activate: true })), />Test mode, ready</);
  assert.match(R.modeRowHtml(Object.assign({}, base, { mode: 'active' })), /rung-mode-state">On</);
  assert.match(R.INTRO, /^Watch each session and act in steps: observe, flag, ask you\.$/);
  assert.match(read('js/pages/terminals.js'), /section\('Automatic actions',/);
  const all = R.INTRO + R.modeRowHtml(base) + R.modeRowHtml(Object.assign({}, base, { mode: 'active' })) + R.wouldHaveText({ count: 0 });
  assert.doesNotMatch(all.replace(/data-rung-[a-z]+/g, ''), /[Ss]hadow|Response rungs|Active/);
});

test('three modes: Off, Test, On, with the stored one marked', () => {
  const R = load();
  const base = { harness: 'claude-code', mode: 'shadow', sessions: 10, sessions_needed: 10, days: 7, days_needed: 7, unintended: 0, complete: true, early_ended: false, can_activate: true, blocking: [] };
  for (const [mode, state] of [['off', 'Off'], ['shadow', 'Test mode, ready'], ['active', 'On']]) {
    const html = R.modeRowHtml(Object.assign({}, base, { mode }));
    assert.match(html, new RegExp(`rung-mode-state[^>]*>${state}<`));
    assert.match(html, />Off</);
    assert.match(html, />Test</);
    assert.match(html, />On</);
    assert.match(html, /data-rung-off="claude-code"/);
    const pressed = { off: 'data-rung-off', shadow: 'data-rung-shadow', active: 'data-rung-on' }[mode];
    assert.match(html, new RegExp(`${pressed}="claude-code"[^>]*aria-pressed="true"`));
  }
});

test('the Off button posts mode off', async () => {
  const R = load();
  const calls = [];
  const btns = {};
  const host = {
    innerHTML: '',
    querySelector() { return { hidden: true, innerHTML: '', querySelector() { return {}; } }; },
    querySelectorAll(sel) {
      if (sel !== '[data-rung-off]') return [];
      const b = { getAttribute: () => 'codex', onclick: null };
      btns.off = b;
      return [b];
    },
  };
  const api = {
    terminalsRungModes: async () => ({ modes: [{ harness: 'codex', mode: 'shadow', sessions: 0, sessions_needed: 10, days: 0, days_needed: 7, unintended: 0, can_activate: false, blocking: [] }] }),
    terminalsRungMode: async (id, body) => { calls.push([id, body]); },
  };
  await R.renderCard(host, api);
  await btns.off.onclick();
  assert.equal(JSON.stringify(calls[0]), JSON.stringify(['codex', { mode: 'off' }]));
});

test('fresh install: the default in force and the Off choice, before any agent is seen', async () => {
  const R = load();
  const calls = [];
  const offs = [];
  const host = {
    innerHTML: '',
    querySelector() { return { hidden: true, innerHTML: '', querySelector() { return {}; } }; },
    querySelectorAll(sel) {
      if (sel !== '[data-rung-off]') return [];
      return Object.keys(R.HARNESS_WORDS).map((id) => { const b = { getAttribute: () => id, onclick: null }; offs.push(b); return b; });
    },
  };
  const line = 'Until you choose: credential rule On for home credentials, Test for project .env files.';
  const api = {
    terminalsRungModes: async () => ({ modes: [], rule_default: line }),
    terminalsRungMode: async (id, body) => { calls.push([id, body]); },
  };
  await R.renderCard(host, api);
  assert.match(host.innerHTML, /Until you choose: credential rule On for home credentials, Test for project \.env files\./);
  for (const [id, label] of Object.entries(R.HARNESS_WORDS)) {
    assert.ok(host.innerHTML.includes(`data-rung-off="${id}"`), id);
    assert.ok(host.innerHTML.includes(`<strong>${label}</strong>`), label);
  }
  assert.doesNotMatch(host.innerHTML, /data-rung-on=/, 'On waits for a test period');
  await offs[0].onclick();
  assert.equal(JSON.stringify(calls[0]), JSON.stringify([offs[0].getAttribute(), { mode: 'off' }]));
  // No server default (every tool has a chosen mode): no line.
  const h2 = { innerHTML: '', querySelector() { return {}; }, querySelectorAll() { return []; } };
  await R.renderCard(h2, { terminalsRungModes: async () => ({ modes: [] }) });
  assert.doesNotMatch(h2.innerHTML, /Until you choose/);
});

test('the row says what is blocking On, and shows a settings-changed note', () => {
  const R = load();
  const base = { harness: 'codex', mode: 'shadow', sessions: 10, sessions_needed: 10, days: 7, days_needed: 7, unintended: 1, complete: false, early_ended: false, can_activate: false,
    blocking: ['1 hold marked not needed in the last 7 days'] };
  assert.match(R.modeRowHtml(base), /1 hold marked not needed in the last 7 days/);
  const on = R.modeRowHtml(Object.assign({}, base, { mode: 'active', can_activate: true, blocking: [], note: 'Settings changed. Review before relying on holds.' }));
  assert.match(on, /Settings changed\. Review before relying on holds\./);
  // The progress line uses the same plain words; only the blocking line is gone.
  assert.doesNotMatch(R.modeRowHtml(Object.assign({}, base, { blocking: [] })), /in the last 7 days/);
});

test('test-mode rule events are shown in one line, app and terminal sessions apart', () => {
  const R = load();
  const base = { harness: 'claude-code', mode: 'shadow', sessions: 3, sessions_needed: 10, days: 2, days_needed: 7, unintended: 0, complete: false, early_ended: false, can_activate: false };
  const html = R.modeRowHtml(Object.assign({}, base, { test_events: { app: 2, terminal: 5 } }));
  assert.match(html, /Rule events in test mode: 2 from app sessions, 5 from terminal sessions/);
  assert.doesNotMatch(R.modeRowHtml(base), /Rule events in test mode/);
});

test('until a mode is chosen the row says what the credential rule does', () => {
  const R = load();
  const base = { harness: 'claude-code', mode: 'shadow', sessions: 0, sessions_needed: 10, days: 0, days_needed: 7, unintended: 0, complete: false, early_ended: false, can_activate: false };
  const line = 'Until you choose: credential rule On for home credentials, Test for project .env files.';
  assert.match(R.modeRowHtml(Object.assign({}, base, { rule_default: line })), /Until you choose: credential rule On for home credentials, Test for project \.env files\./);
  assert.doesNotMatch(R.modeRowHtml(Object.assign({}, base, { rule_default: null })), /Until you choose/);
});
