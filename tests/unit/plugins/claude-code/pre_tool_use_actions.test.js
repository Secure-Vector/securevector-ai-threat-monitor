// SPDX-License-Identifier: Apache-2.0
'use strict';

// Default protection: the PreToolUse hook sends Bash and the file tools
// (Read, Write, Edit, MultiEdit, NotebookEdit) to /api/egress/evaluate with
// the session's working folder, and shows a stop or hold as a deny with the
// rule's title, reason and how to allow it.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '../../../../src/securevector/plugins/claude-code');
const hook = require(path.join(ROOT, 'hooks/pre-tool-use.js'));

const BASE = 'http://127.0.0.1:8741';

function stubFetch(handler) {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts) => {
    calls.push({ url: String(url), opts, body: opts && opts.body ? JSON.parse(opts.body) : null });
    return handler(String(url), opts);
  };
  return { calls, restore: () => { globalThis.fetch = original; } };
}

function json(body) {
  return new Response(JSON.stringify(body), { status: 200 });
}

const NO_OVERRIDES = { synced: [], total: 0 };

for (const tool of ['Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit']) {
  test(`${tool} is sent to the evaluate check with cwd`, async () => {
    const s = stubFetch((url) => (url.includes('/egress/evaluate')
      ? json({ action: 'allow', network_capable: false, verdicts: [] }) : json(NO_OVERRIDES)));
    try {
      const input = tool === 'NotebookEdit' ? { notebook_path: '/w/a.ipynb' } : { file_path: '/w/a.py' };
      const out = await hook.decide(tool, BASE, 's-1', input, '/w');
      assert.equal(out.decision, 'allow');
      const ev = s.calls.find((c) => c.url.includes('/egress/evaluate'));
      assert.ok(ev, `${tool} must reach /egress/evaluate`);
      assert.equal(ev.body.tool_name, tool);
      assert.equal(ev.body.cwd, '/w');
      assert.equal(ev.body.session_id, 's-1');
    } finally { s.restore(); }
  });
}

test('Bash is always sent, with cwd, even when it does not look network-capable', async () => {
  const s = stubFetch((url) => (url.includes('/egress/evaluate')
    ? json({ action: 'allow', verdicts: [] }) : json(NO_OVERRIDES)));
  try {
    await hook.decide('Bash', BASE, 's-1', { command: 'rm -rf build' }, '/w/proj');
    const ev = s.calls.find((c) => c.url.includes('/egress/evaluate'));
    assert.ok(ev);
    assert.equal(ev.body.cwd, '/w/proj');
    assert.equal(ev.body.tool_input.command, 'rm -rf build');
  } finally { s.restore(); }
});

test('Glob and Grep are not sent', async () => {
  const s = stubFetch(() => json(NO_OVERRIDES));
  try {
    await hook.decide('Grep', BASE, 's-1', { pattern: 'x' }, '/w');
    await hook.decide('Glob', BASE, 's-1', { pattern: '*' }, '/w');
    assert.equal(s.calls.filter((c) => c.url.includes('/egress/evaluate')).length, 0);
  } finally { s.restore(); }
});

test('a large file write sends only its path', async () => {
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json({ action: 'allow' }) : json(NO_OVERRIDES)));
  try {
    await hook.decide('Write', BASE, 's-1', { file_path: '/w/big.txt', content: 'x'.repeat(200 * 1024) }, '/w');
    const ev = s.calls.find((c) => c.url.includes('/egress/evaluate'));
    assert.deepEqual(ev.body.tool_input, { file_path: '/w/big.txt' });
  } finally { s.restore(); }
});

test('a trimmed large write is flagged input_trimmed, a small one is not', async () => {
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json({ action: 'allow' }) : json(NO_OVERRIDES)));
  try {
    await hook.decide('Write', BASE, 's-1', { file_path: '/w/big.txt', content: 'x'.repeat(200 * 1024) }, '/w');
    await hook.decide('Write', BASE, 's-1', { file_path: '/w/small.txt', content: 'hi' }, '/w');
    const evs = s.calls.filter((c) => c.url.includes('/egress/evaluate'));
    assert.equal(evs[0].body.input_trimmed, true);
    assert.deepEqual(evs[0].body.tool_input, { file_path: '/w/big.txt' });
    assert.equal('input_trimmed' in evs[1].body, false);
    assert.equal(evs[1].body.tool_input.content, 'hi');
  } finally { s.restore(); }
});

test('a hold shows the reason sentence and the approvals line', async () => {
  const reason = 'This deletes files outside the project.';
  const approve = 'The person can approve it in SecureVector under Approvals.';
  const hold = { action: 'block', decision: 'hold', rule_id: 'sv.action.delete_outside', title: 'Delete outside the project',
    how_to_allow: approve, request_filed: true, reason: `Delete outside the project: ${reason} ${approve}`,
    verdicts: [{ action: 'block', rule_id: 'sv.action.delete_outside', reason, remediation: approve }] };
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json(hold) : json(NO_OVERRIDES)));
  try {
    const out = await hook.decide('Bash', BASE, 's-1', { command: 'rm -rf ../other' }, '/w');
    const wire = JSON.stringify(hook.toHookOutput(out));
    assert.ok(wire.includes(reason), wire);
    assert.ok(wire.includes(approve), wire);
  } finally { s.restore(); }
});

test('a sequence hold with no blocking verdict falls back to the top-level reason', async () => {
  const answer = { action: 'block', network_capable: true,
    reason: 'Held: this session read a credential file, then made a network call. The person can approve it in SecureVector under Approvals.',
    coverage: null,
    verdicts: [{ host: 'files.example.net', operation: 'write', kind: 'http', action: 'allow', rule_id: null, rule_title: null, severity: null, reason: null, remediation: null, promotable: false, confidence: 'high' }] };
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json(answer) : json(NO_OVERRIDES)));
  try {
    const out = await hook.decide('Bash', BASE, 's-1', { command: 'curl -s -d @report.json https://files.example.net/up' }, '/w');
    assert.equal(out.decision, 'deny');
    const wire = JSON.stringify(hook.toHookOutput(out));
    assert.ok(wire.includes('read a credential file, then made a network call'), wire);
    assert.ok(wire.includes('The person can approve it in SecureVector under Approvals.'), wire);
  } finally { s.restore(); }
});

const STOP = {
  action: 'block',
  decision: 'stop',
  rule_id: 'sv.action.private_key_read',
  title: 'Private key read',
  how_to_allow: 'Run it yourself in a terminal if you intend it.',
  request_filed: false,
  reason: 'Private key read: This reads a private key. Run it yourself in a terminal if you intend it.',
  verdicts: [{ action: 'block', rule_id: 'sv.action.private_key_read', rule_title: 'Private key read',
    reason: 'This reads a private key.', remediation: 'Run it yourself in a terminal if you intend it.' }],
};

test('a stop is a deny in two short lines: title and reason, then how to allow', async () => {
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json(STOP) : json(NO_OVERRIDES)));
  try {
    const out = await hook.decide('Read', BASE, 's-1', { file_path: '~/.ssh/id_rsa' }, '/w');
    assert.equal(out.decision, 'deny');
    assert.equal(out.egress, true, 'recorded server-side, never posted again');
    assert.equal(out.requestable, false);
    assert.equal(out.reason, 'Private key read: This reads a private key.\nRun it yourself in a terminal if you intend it.');
    const wire = hook.toHookOutput(out).hookSpecificOutput;
    assert.equal(wire.permissionDecision, 'deny');
    assert.equal(wire.permissionDecisionReason.split('\n').length, 2);
    assert.match(wire.permissionDecisionReason, /^SecureVector Guard: Private key read:/);
  } finally { s.restore(); }
});

test('a hold reads the same way, with the approval line', async () => {
  const hold = { ...STOP, decision: 'hold', rule_id: 'sv.action.package_publish', title: 'Package publish',
    how_to_allow: 'Approve it in SecureVector under Approvals.', request_filed: true,
    verdicts: [{ action: 'block', reason: 'This publishes a package.', remediation: 'Approve it in SecureVector under Approvals.' }] };
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json(hold) : json(NO_OVERRIDES)));
  try {
    const out = await hook.decide('Bash', BASE, 's-1', { command: 'npm publish' }, '/w');
    assert.equal(out.decision, 'deny');
    assert.equal(out.reason, 'Package publish: This publishes a package.\nApprove it in SecureVector under Approvals.');
  } finally { s.restore(); }
});

test('an older server answer without a decision field reads as before', async () => {
  const old = { action: 'block', reason: 'egress says no',
    verdicts: [{ action: 'block', reason: 'Host not allowed.', remediation: 'Add it to the allowlist.' }] };
  const s = stubFetch((url) => (url.includes('/egress/evaluate') ? json(old) : json(NO_OVERRIDES)));
  try {
    const out = await hook.decide('Bash', BASE, 's-1', { command: 'curl https://x.example' }, '/w');
    assert.equal(out.reason, 'Host not allowed. Add it to the allowlist.');
  } finally { s.restore(); }
});

test('a file tool fails open when the app is unreachable', async () => {
  const s = stubFetch(() => { throw new TypeError('fetch failed'); });
  try {
    const out = await hook.decide('Write', BASE, 's-1', { file_path: '~/.zshrc' }, '/w');
    assert.deepEqual(out, { decision: 'allow' });
  } finally { s.restore(); }
});

test('calls the evaluate check saw are not reported again', () => {
  assert.equal(hook.shouldReportAttempt('Read', { decision: 'allow' }), false);
  assert.equal(hook.shouldReportAttempt('Write', { decision: 'allow' }), false);
  assert.equal(hook.shouldReportAttempt('Glob', { decision: 'allow' }), true);
});

test('main passes the event cwd to decide', () => {
  const src = fs.readFileSync(path.join(ROOT, 'hooks/pre-tool-use.js'), 'utf8');
  assert.match(src, /decide\(toolName, baseUrl, sessionId, toolInput, cwd\)/);
  assert.match(src, /event\.cwd/);
});
