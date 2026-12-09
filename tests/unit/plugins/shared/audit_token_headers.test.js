/**
 * Inside a task the app launched, the after-call posts carry the task id
 * and hook token, so the app accepts rule state changes (arming, session
 * end) for that session only from its own hooks.
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const PLUGINS = ['claude-code', 'codex', 'copilot-cli', 'opencode', 'cursor', 'antigravity'];

function load(plugin) {
  const file = path.resolve(__dirname, `../../../../src/securevector/plugins/${plugin}/lib/client.js`);
  delete require.cache[file];
  return require(file);
}

async function captureHeaders(plugin, env) {
  const saved = { task: process.env.SV_TERMINAL_TASK_ID, token: process.env.SV_TERMINAL_HOOK_TOKEN };
  const original = globalThis.fetch;
  let headers = null;
  globalThis.fetch = async (_url, opts) => { headers = opts.headers; return new Response('{}', { status: 200 }); };
  try {
    if (env) {
      process.env.SV_TERMINAL_TASK_ID = env.task;
      process.env.SV_TERMINAL_HOOK_TOKEN = env.token;
    } else {
      delete process.env.SV_TERMINAL_TASK_ID;
      delete process.env.SV_TERMINAL_HOOK_TOKEN;
    }
    load(plugin).postJsonAndForget('http://x/api/tool-permissions/call-audit', { tool_id: 'bash' });
    await new Promise((r) => setImmediate(r));
    return headers;
  } finally {
    globalThis.fetch = original;
    if (saved.task === undefined) delete process.env.SV_TERMINAL_TASK_ID; else process.env.SV_TERMINAL_TASK_ID = saved.task;
    if (saved.token === undefined) delete process.env.SV_TERMINAL_HOOK_TOKEN; else process.env.SV_TERMINAL_HOOK_TOKEN = saved.token;
  }
}

for (const plugin of PLUGINS) {
  test(`${plugin}: after-call posts carry the task's hook token inside a launched task`, async () => {
    const h = await captureHeaders(plugin, { task: 'task-1', token: 'tok-1' });
    assert.equal(h['x-sv-terminal-task'], 'task-1');
    assert.equal(h['x-sv-terminal-hook'], 'tok-1');
    assert.equal(h['content-type'], 'application/json');
  });

  test(`${plugin}: outside a launched task no token header is sent`, async () => {
    const h = await captureHeaders(plugin, null);
    assert.equal(h['x-sv-terminal-task'], undefined);
    assert.equal(h['x-sv-terminal-hook'], undefined);
  });
}
