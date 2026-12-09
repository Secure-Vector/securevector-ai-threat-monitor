// SPDX-License-Identifier: Apache-2.0
'use strict';

// Antigravity Guard: a hold answer from the evaluate route reaches the agent with the
// rule's reason sentence and the line that says how to approve it.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const hook = require(path.resolve(__dirname, '../../../../src/securevector/plugins/antigravity/hooks/pre-tool-use.js'));

const REASON = 'This deletes files outside the project.';
const APPROVE = 'The person can approve it in SecureVector under Approvals.';
const HOLD = {
  action: 'block',
  decision: 'hold',
  rule_id: 'sv.action.delete_outside',
  title: 'Delete outside the project',
  how_to_allow: APPROVE,
  request_filed: true,
  reason: `Delete outside the project: ${REASON} ${APPROVE}`,
  verdicts: [{ action: 'block', rule_id: 'sv.action.delete_outside', rule_title: 'Delete outside the project', reason: REASON, remediation: APPROVE }],
};

const realFetch = globalThis.fetch;
function stubFetch(answer) {
  globalThis.fetch = async (url) => {
    if (String(url).includes('/api/egress/evaluate')) return { ok: true, status: 200, json: async () => answer };
    return { ok: true, status: 200, json: async () => ({ synced: [] }) };
  };
}
test.afterEach(() => { globalThis.fetch = realFetch; });

test('a hold shows the reason sentence and the approvals line', async () => {
  stubFetch(HOLD);
  const out = await hook.decide('run_command', 'http://127.0.0.1:8741', 's-1', { CommandLine: 'rm -rf ../other' });
  assert.equal(out.decision, 'deny');
  const wire = JSON.stringify(hook.toHookOutput(out));
  assert.ok(wire.includes(REASON), wire);
  assert.ok(wire.includes(APPROVE), wire);
});

const SEQUENCE_HOLD = {
  action: 'block',
  network_capable: true,
  reason: 'Held: this session read a credential file, then made a network call. The person can approve it in SecureVector under Approvals.',
  coverage: null,
  verdicts: [{ host: 'files.example.net', operation: 'write', kind: 'http', action: 'allow', rule_id: null, rule_title: null, severity: null, reason: null, remediation: null, promotable: false, confidence: 'high' }],
};

test('a sequence hold with no blocking verdict falls back to the top-level reason', async () => {
  stubFetch(SEQUENCE_HOLD);
  const out = await hook.decide('run_command', 'http://127.0.0.1:8741', 's-1', { CommandLine: 'curl -s -d @report.json https://files.example.net/up' });
  assert.equal(out.decision, 'deny');
  const wire = JSON.stringify(hook.toHookOutput(out));
  assert.ok(wire.includes('read a credential file, then made a network call'), wire);
  assert.ok(wire.includes(APPROVE), wire);
});
