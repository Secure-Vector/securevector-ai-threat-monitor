// SPDX-License-Identifier: Apache-2.0
'use strict';

// B6: Codex, Cursor, Copilot CLI and Antigravity send their file read, write,
// edit and delete calls and their shell calls to /api/egress/evaluate with the
// working folder (cwd), in the shape Claude Code uses (tool_name, tool_input,
// runtime_kind, session_id, cwd), so the app's action rules decide them.
// Each event below is the harness's real hook payload shape:
//   Codex: pre-tool-use.command.input schema in the codex 0.162.1 binary.
//   Cursor: preToolUse / beforeShellExecution in Cursor 3.32 agent host.
//   Copilot CLI: preToolUse {sessionId, cwd, toolName, toolArgs} in 1.0.86.
//   Antigravity: the hooks contract embedded in agy 1.2.7.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const PLUGINS = path.resolve(__dirname, '../../../../src/securevector/plugins');

function appStub(evaluateAnswer) {
  const seen = [];
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        if (req.url.includes('/egress/evaluate')) {
          seen.push(JSON.parse(body));
          res.end(JSON.stringify(evaluateAnswer || { action: 'allow', verdicts: [] }));
        } else {
          res.end(JSON.stringify({ synced: [], total: 0 }));
        }
      });
    });
    s.listen(0, '127.0.0.1', () => resolve({ server: s, seen, url: `http://127.0.0.1:${s.address().port}` }));
  });
}

function run(script, event, url) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-b6-'));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script], {
      env: { ...process.env, HOME: home, USERPROFILE: home, SECUREVECTOR_ENGINE_ENDPOINT: url },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (c) => { out += c; });
    child.on('close', () => { fs.rmSync(home, { recursive: true, force: true }); resolve(out); });
    child.stdin.end(JSON.stringify(event));
  });
}

async function evaluated(script, event) {
  const app = await appStub();
  try {
    await run(script, event, app.url);
    return app.seen;
  } finally {
    app.server.close();
  }
}

const PATCH = '*** Begin Patch\n*** Update File: /home/me/.zshrc\n@@\n+export X=1\n*** End Patch\n';
const HOLD = {
  action: 'block', decision: 'hold', title: 'Private key read',
  how_to_allow: 'Approve it in SecureVector.',
  verdicts: [{ action: 'block', reason: 'reads a private key' }],
};

// --- Codex ----------------------------------------------------------------

const CODEX = path.join(PLUGINS, 'codex/hooks/pre-tool-use.js');
const codexEvent = (tool_name, tool_input) => ({
  session_id: 'cx1', cwd: '/w/proj', hook_event_name: 'PreToolUse', model: 'm', permission_mode: 'default',
  tool_name, tool_input, tool_use_id: 't1', transcript_path: null, turn_id: 'u1',
});

test('codex: apply_patch is sent with cwd and the patch as Codex sends it', async () => {
  const seen = await evaluated(CODEX, codexEvent('apply_patch', { command: PATCH }));
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0], {
    tool_name: 'apply_patch', tool_input: { command: PATCH }, runtime_kind: 'codex', session_id: 'cx1', cwd: '/w/proj',
  });
});

test('codex: Bash carries cwd', async () => {
  const seen = await evaluated(CODEX, codexEvent('Bash', { command: 'rm -rf ../x' }));
  assert.equal(seen[0].cwd, '/w/proj');
  assert.deepEqual(seen[0].tool_input, { command: 'rm -rf ../x' });
});

test('codex: a large patch keeps its file headers and is marked trimmed', async () => {
  const big = `*** Begin Patch\n*** Add File: /w/proj/big.txt\n${'+y\n'.repeat(40000)}*** Update File: /home/me/.bashrc\n@@\n+z\n*** End Patch\n`;
  const seen = await evaluated(CODEX, codexEvent('apply_patch', { command: big }));
  assert.equal(seen[0].input_trimmed, true);
  assert.match(seen[0].tool_input.command, /\*\*\* Add File: \/w\/proj\/big\.txt/);
  assert.match(seen[0].tool_input.command, /\*\*\* Update File: \/home\/me\/\.bashrc/);
  assert.ok(seen[0].tool_input.command.length < 1000);
});

test('codex: an action-rule hold is a deny with the rule title', async () => {
  const app = await appStub(HOLD);
  try {
    const out = await run(CODEX, codexEvent('apply_patch', { command: PATCH }), app.url);
    assert.match(out, /deny/);
    assert.match(out, /Private key read: reads a private key/);
  } finally {
    app.server.close();
  }
});

// --- Copilot CLI ------------------------------------------------------------

const COPILOT = path.join(PLUGINS, 'copilot-cli/hooks/pre-tool-use.js');
const copilotEvent = (toolName, toolArgs) => ({ sessionId: 'cp1', timestamp: 1, cwd: '/w/proj', toolName, toolArgs });

for (const [tool, args] of [
  ['view', { path: '/home/me/.ssh/id_ed25519' }],
  ['create', { path: '/home/me/.zshrc', file_text: 'x' }],
  ['edit', { path: '/w/proj/a.py', old_str: 'a', new_str: 'b' }],
  ['bash', { command: 'cat ~/.ssh/id_rsa', description: 'd' }],
]) {
  test(`copilot-cli: ${tool} is sent with its parsed args and cwd`, async () => {
    const seen = await evaluated(COPILOT, copilotEvent(tool, JSON.stringify(args)));
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0], { tool_name: tool, tool_input: args, runtime_kind: 'copilot-cli', session_id: 'cp1', cwd: '/w/proj' });
  });
}

test('copilot-cli: the freeform apply_patch string is sent as input', async () => {
  const seen = await evaluated(COPILOT, copilotEvent('apply_patch', PATCH));
  assert.deepEqual(seen[0].tool_input, { input: PATCH });
  assert.equal(seen[0].cwd, '/w/proj');
});

// --- Antigravity -------------------------------------------------------------

const AGY = path.join(PLUGINS, 'antigravity/hooks/pre-tool-use.js');
const agyEvent = (name, args) => ({
  toolCall: { name, args }, stepIdx: 3, conversationId: 'ag1', workspacePaths: ['/w/proj'], modelName: 'auto',
});

for (const [tool, args] of [
  ['view_file', { AbsolutePath: '/home/me/.ssh/id_rsa' }],
  ['write_to_file', { TargetFile: '/home/me/.zshrc', CodeContent: 'x' }],
  ['replace_file_content', { TargetFile: '/w/proj/a.py' }],
  ['multi_replace_file_content', { TargetFile: '/w/proj/a.py' }],
  ['run_command', { CommandLine: 'rm -rf build', Cwd: '/w/proj' }],
]) {
  test(`antigravity: ${tool} is sent with the workspace as cwd`, async () => {
    const seen = await evaluated(AGY, agyEvent(tool, args));
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0], { tool_name: tool, tool_input: args, runtime_kind: 'antigravity', session_id: 'ag1', cwd: '/w/proj' });
  });
}

// --- Cursor -----------------------------------------------------------------

const CURSOR_TOOL = path.join(PLUGINS, 'cursor/hooks/before-tool.js');
const CURSOR_SHELL = path.join(PLUGINS, 'cursor/hooks/before-shell.js');
const cursorEvent = (tool_name, tool_input) => ({
  conversation_id: 'cu1', generation_id: 'g1', hook_event_name: 'preToolUse', workspace_roots: ['/w/proj'],
  tool_name, tool_input, tool_use_id: 't1',
});

for (const [tool, args] of [
  ['Read', { file_path: '/home/me/.ssh/id_rsa' }],
  ['Write', { file_path: '/home/me/.zshrc', content: 'x' }],
  ['Delete', { file_path: '/etc/hosts' }],
]) {
  test(`cursor: preToolUse ${tool} is sent with the workspace as cwd`, async () => {
    const seen = await evaluated(CURSOR_TOOL, cursorEvent(tool, args));
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0], {
      tool_name: tool, tool_input: args, runtime_kind: 'cursor', session_id: 'cu1', mcp_endpoint: null, cwd: '/w/proj',
    });
  });
}

test('cursor: preToolUse leaves Shell and MCP to their own hooks', async () => {
  assert.equal((await evaluated(CURSOR_TOOL, cursorEvent('Shell', { command: 'ls', cwd: '/w' }))).length, 0);
  assert.equal((await evaluated(CURSOR_TOOL, cursorEvent('MCP:read', { a: 1 }))).length, 0);
});

test('cursor: a large Write sends the path and is marked trimmed', async () => {
  const seen = await evaluated(CURSOR_TOOL, cursorEvent('Write', { file_path: '/w/proj/a.txt', content: 'x'.repeat(70000) }));
  assert.deepEqual(seen[0].tool_input, { file_path: '/w/proj/a.txt' });
  assert.equal(seen[0].input_trimmed, true);
});

test('cursor: a hold on a file tool is a deny with the rule title', async () => {
  const app = await appStub(HOLD);
  try {
    const out = JSON.parse(await run(CURSOR_TOOL, cursorEvent('Read', { file_path: '/home/me/.ssh/id_rsa' }), app.url));
    assert.equal(out.permission, 'deny');
    assert.match(out.user_message, /Private key read: reads a private key/);
  } finally {
    app.server.close();
  }
});

test('cursor: app down, preToolUse still allows', async () => {
  const out = JSON.parse(await run(CURSOR_TOOL, cursorEvent('Read', { file_path: '/a' }), 'http://127.0.0.1:9'));
  assert.equal(out.permission, 'allow');
});

test('cursor: beforeShellExecution carries cwd', async () => {
  const seen = await evaluated(CURSOR_SHELL, {
    conversation_id: 'cu1', hook_event_name: 'beforeShellExecution', command: 'rm -rf ../x', cwd: '/w/proj', workspace_roots: ['/w'],
  });
  assert.equal(seen[0].cwd, '/w/proj');
  assert.deepEqual(seen[0].tool_input, { command: 'rm -rf ../x' });
});

test('cursor: hooks.json wires preToolUse to the file tools only', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(PLUGINS, 'cursor/hooks/hooks.json'), 'utf8'));
  const entry = cfg.hooks.preToolUse && cfg.hooks.preToolUse[0];
  assert.ok(entry);
  assert.match(entry.command, /hooks\/before-tool\.js/);
  const re = new RegExp(entry.matcher);
  for (const t of ['Read', 'Write', 'Delete']) assert.ok(re.test(t), t);
  for (const t of ['Shell', 'MCP:x', 'Grep', 'ReadLints']) assert.ok(!re.test(t), t);
});
