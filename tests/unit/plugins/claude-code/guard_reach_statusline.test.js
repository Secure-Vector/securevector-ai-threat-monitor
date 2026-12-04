// SPDX-License-Identifier: Apache-2.0
'use strict';

// D1: when the PreToolUse hook's last decision request could not reach the
// app (connection refused or timeout), the status line reads exactly
// "Guard not reachable". The next decision request that reaches the app
// puts the status line back to normal.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '../../../../src/securevector/plugins/claude-code');
const PRE = path.join(ROOT, 'hooks/pre-tool-use.js');
const SL = path.join(ROOT, 'hooks/statusline.js');

function run(script, input, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (c) => { out += c; });
    child.on('close', () => resolve(out));
    child.stdin.end(input);
  });
}

// A port nothing listens on: a closed loopback port refuses at once.
function closedPort() {
  return new Promise((resolve) => {
    const s = http.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function appStub() {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(req.url.includes('/egress/evaluate')
        ? JSON.stringify({ action: 'allow', verdicts: [] })
        : JSON.stringify({ synced: [], total: 0 }));
    });
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
}

const CALL = JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'ls' }, session_id: 's1', cwd: '/tmp' });
const plain = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');

test('app down: the status line says "Guard not reachable", then recovers', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-reach-'));
  try {
    const down = `http://127.0.0.1:${await closedPort()}`;
    const env = { HOME: home, USERPROFILE: home, SECUREVECTOR_ENGINE_ENDPOINT: down, NO_COLOR: '1' };
    const verdict = JSON.parse(await run(PRE, CALL, env));
    assert.equal(verdict.hookSpecificOutput.permissionDecision, 'allow'); // still fails open
    assert.equal(await run(SL, '{}', env), 'Guard not reachable\n');

    const app = await appStub();
    try {
      const up = `http://127.0.0.1:${app.address().port}`;
      await run(PRE, CALL, { ...env, SECUREVECTOR_ENGINE_ENDPOINT: up });
      const line = plain(await run(SL, '{}', { ...env, SECUREVECTOR_ENGINE_ENDPOINT: up }));
      assert.doesNotMatch(line, /not reachable/);
    } finally {
      app.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('a tool that sends no decision request leaves the reach state alone', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-reach-'));
  try {
    const down = `http://127.0.0.1:${await closedPort()}`;
    const env = { HOME: home, USERPROFILE: home, SECUREVECTOR_ENGINE_ENDPOINT: down, NO_COLOR: '1' };
    await run(PRE, JSON.stringify({ tool_name: '', tool_input: {} }), env);
    assert.equal(fs.existsSync(path.join(home, '.securevector', 'guard-reach.json')), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
