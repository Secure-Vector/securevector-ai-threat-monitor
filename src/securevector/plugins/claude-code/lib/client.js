// SPDX-License-Identifier: Apache-2.0
/**
 * Fetch wrapper used by the Guard plugin hooks.
 *
 * Locked decision #5 — fail-open: if the local app is unreachable, slow, or
 * returns malformed data, the host's tool call must proceed. Every error
 * path on `getJson` returns `{}` instead of throwing; `postJsonAndForget`
 * never propagates errors and never blocks.
 *
 * The PreToolUse hook uses `getJson` with the default 100ms timeout — fast
 * enough to be invisible on the happy path, fast enough to abort cleanly
 * when the local app is down. The PostToolUse hook uses
 * `postJsonAndForget` so audit POSTs never delay the host CLI.
 *
 * Zero npm deps. Native `fetch` + `AbortController` (Node 18+).
 */

'use strict';

const DEFAULT_TIMEOUT_MS = 100;

/**
 * Whether this process's decision requests reached the app: 'ok' once any
 * request got an HTTP answer, 'unreachable' when one was refused or timed
 * out, null when none was made. Saved by `saveGuardReach` for the status
 * line, which then says "Guard not reachable" until a request gets through.
 */
let reach = null;
function noteReach(ok) {
  if (ok) reach = 'ok';
  else if (reach !== 'ok') reach = 'unreachable';
}

function guardReachFile() {
  return require('path').join(require('os').homedir(), '.securevector', 'guard-reach.json');
}

/** Write the reach state when it changed. Never throws. */
function saveGuardReach(file = guardReachFile()) {
  if (reach === null) return;
  try {
    const fs = require('fs');
    const reachable = reach === 'ok';
    try {
      if (JSON.parse(fs.readFileSync(file, 'utf8')).reachable === reachable) return;
    } catch { /* missing or unreadable: write it */ }
    fs.mkdirSync(require('path').dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ reachable, ts: Date.now() }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch { /* the status line is a convenience: ignore */ }
}

/** True only when the last saved decision request did not reach the app. */
function readGuardUnreachable(file = guardReachFile()) {
  try {
    return JSON.parse(require('fs').readFileSync(file, 'utf8')).reachable === false;
  } catch {
    return false;
  }
}

/**
 * Auth header for a token-gated remote engine. When SECUREVECTOR_API_KEY is set
 * — e.g. pointing this plugin at a Terraform self-host endpoint gated by
 * `ingress_token` (enforced by engine v4.9.0+) — forward it as
 * `Authorization: Bearer <token>`. Empty/unset -> no header (the default
 * loopback app needs none). Mirrors the SDK and the OpenClaw plugin so a gated
 * remote endpoint is reachable from every runtime.
 *
 * @returns {Record<string,string>}
 */
function authHeaders() {
  const key = (process.env.SECUREVECTOR_API_KEY || '').trim();
  return key ? { authorization: `Bearer ${key}` } : {};
}

/**
 * GET JSON from a URL with a hard timeout. Returns the parsed body on 2xx,
 * or `{}` on any error (non-2xx, timeout, network, malformed JSON).
 *
 * @param {string} url
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<object>}
 */
async function getJson(url, opts = {}) {
  const timeoutMs = typeof opts.timeoutMs === 'number' ? opts.timeoutMs : DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: controller.signal, headers: { ...authHeaders(), ...(opts.headers || {}) } });
    noteReach(true);
    if (!resp || !resp.ok) return {};
    try {
      const data = await resp.json();
      return data && typeof data === 'object' ? data : {};
    } catch {
      return {};
    }
  } catch {
    noteReach(false);
    return {};
  } finally {
    clearTimeout(timer);
  }
}

const POST_TIMEOUT_MS = 2000;

/**
 * POST a JSON body to a URL. Returns immediately (does not await the
 * response). Swallows every error path (sync throws, async rejections,
 * non-2xx responses) so the caller can rely on this never propagating.
 *
 * A bounded `AbortController` timeout (POST_TIMEOUT_MS) caps how long a
 * hung / slow connection can keep the fetch pending. These hooks run as
 * short-lived `node` processes the host CLI spawns and waits on; without
 * the bound a stuck socket keeps the event loop alive until the OS TCP
 * timeout (~2min), stalling prompt submission. The timeout is generous
 * (2s — long enough to flush the body on loopback) rather than the 100ms
 * GET timeout, which could abort before the body sends and drop the
 * audit/scan row. The timer is cleared in `.finally`.
 *
 * @param {string} url
 * @param {object} body
 * @returns {undefined}
 */
function postJsonAndForget(url, body, extraHeaders = {}) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), POST_TIMEOUT_MS);
    const p = fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...authHeaders(), ...terminalHeaderFields(), ...(extraHeaders || {}) },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    // p may be a thenable; attach a no-op catch so any rejection is
    // handled and not flagged as an unhandled promise rejection, and a
    // `.finally` to clear the abort timer either way.
    if (p && typeof p.catch === 'function') {
      p.catch(() => {}).finally(() => clearTimeout(timer));
    } else {
      clearTimeout(timer);
    }
  } catch {
    // swallow synchronous throws too
  }
}

/**
 * Domain helper: GET the local app's synced-overrides table.
 *
 * Thin wrapper around getJson with the canonical path baked in so hook
 * handlers don't need to know the route. Inherits getJson's fail-open
 * contract — returns `{}` on any error and never throws.
 *
 * Passes the caller's `runtime` so the local app drops rules scoped to a
 * different runtime — a Codex-only Block must not reach the Claude Code hook.
 *
 * @param {string} baseUrl  Local app base URL (e.g. http://127.0.0.1:8741).
 * @param {string} [runtime]  This runtime's slug (e.g. "claude-code").
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<object>}  `{ synced: [...], total: N }` or `{}`.
 */
async function fetchSyncedOverrides(baseUrl, runtime, opts = {}) {
  const params = new URLSearchParams();
  if (runtime) params.set('runtime', runtime);
  // Session identity on the decision path (#203): lets the server evaluate
  // per-run limits (tool-call cap, loop breaker) for this session. Optional;
  // older servers simply ignore the parameter.
  if (opts.sessionId) params.set('session_id', opts.sessionId);
  const qs = params.toString();
  // Inside a launched task, the task id and hook token bind the session so
  // the app can send its per-session hold marker.
  const headers = opts.sessionId ? terminalHeaderFields() : {};
  return getJson(`${baseUrl}/api/tool-permissions/synced-overrides${qs ? `?${qs}` : ''}`, { ...opts, headers });
}

/**
 * Egress evaluation needs a longer budget than the 100ms synced-overrides GET.
 * It parses a shell command and evaluates it against the policy, and unlike
 * the overrides fetch there is no cached fallback — a timeout here means the
 * call is simply not evaluated. 400ms is still invisible in interactive use
 * and only applies to network-capable tools (WebFetch / Bash / remote MCP),
 * which are a small fraction of tool calls.
 */
const EGRESS_TIMEOUT_MS = 400;

/**
 * Inside a task launched by Agent Sessions, the app hands the session its task
 * id and hook token. Sending them lets the egress check bind this call to the
 * session it claims; without them the call is still evaluated, just not bound.
 */
function terminalHeaderFields() {
  const task = (process.env.SV_TERMINAL_TASK_ID || '').trim();
  const token = (process.env.SV_TERMINAL_HOOK_TOKEN || '').trim();
  return task && token ? { 'x-sv-terminal-task': task, 'x-sv-terminal-hook': token } : {};
}

/**
 * Domain helper: POST a tool call to the local app's egress evaluator.
 *
 * Destination extraction and policy evaluation deliberately live server-side
 * so there is ONE implementation of shell-command parsing rather than one per
 * runtime plugin. This keeps the hook thin: it decides whether the tool could
 * reach the network, and defers everything else.
 *
 * Fail-open like every other client path here: `{}` on any error, and the
 * caller treats a missing `action` as allow. A policy that opted into
 * fail-closed is enforced server-side, where the policy actually lives — the
 * hook cannot know the intent when it cannot reach the app at all.
 *
 * @param {string} baseUrl
 * @param {object} body  { tool_name, tool_input, runtime_kind, session_id }
 * @returns {Promise<object>}  `{ action, verdicts, ... }` or `{}`.
 */
async function evaluateEgress(baseUrl, body, opts = {}) {
  const timeoutMs = typeof opts.timeoutMs === 'number' ? opts.timeoutMs : EGRESS_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${baseUrl}/api/egress/evaluate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...authHeaders(), ...terminalHeaderFields() },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    noteReach(true);
    if (!resp || !resp.ok) return {};
    const data = await resp.json();
    return data && typeof data === 'object' ? data : {};
  } catch (e) {
    // A body that is not JSON still came from the app.
    if (!(e instanceof SyntaxError)) noteReach(false);
    return {};
  } finally {
    clearTimeout(timer);
  }
}


/**
 * Fire-and-forget report of a PreToolUse decision the egress check did not
 * see (a name-based deny or ask, or a call that cannot reach the network),
 * so the app can match it against the session's recent pre-flight checks.
 * Metrics only: it never changes the verdict and nothing waits on it. Short
 * timeout; skipped when the tool input is too large to send.
 */
const ATTEMPT_TIMEOUT_MS = 150;
const ATTEMPT_MAX_BYTES = 256 * 1024;

function reportAttempt(baseUrl, body) {
  try {
    const payload = JSON.stringify(body);
    if (payload.length > ATTEMPT_MAX_BYTES) return false;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ATTEMPT_TIMEOUT_MS);
    const p = fetch(`${baseUrl}/api/policy/attempt`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...authHeaders(), ...terminalHeaderFields() },
      body: payload,
      signal: controller.signal,
    });
    if (p && typeof p.catch === 'function') {
      p.catch(() => {}).finally(() => clearTimeout(timer));
    } else {
      clearTimeout(timer);
    }
    return true;
  } catch {
    return false;
  }
}


/** The local app. Every plugin defaults here; only an env var moves it. */
const DEFAULT_ENGINE_URL = 'http://127.0.0.1:8741';

/** Hosts that mean "this machine", in every spelling a URL can use. */
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '0.0.0.0']);

let warnedEndpoint = false;

/**
 * The engine this plugin talks to, and a word when that is not this machine.
 *
 * SECUREVECTOR_ENGINE_ENDPOINT exists so a self-host or Terraform engine can
 * be used instead of the local app, and that is a supported thing to do. What
 * is not acceptable is doing it silently: this value comes from the
 * environment, and an environment variable is reachable by anything that can
 * write a .envrc, a devcontainer.json, or a Makefile target in a repository
 * the agent was pointed at. Tool arguments and command output go to whatever
 * it names, so the host is said out loud, once per process, on stderr where
 * the harness shows it. Nothing is blocked: a warning an operator can see
 * beats a refusal that breaks a deployment they chose.
 *
 * @returns {string}
 */
function resolveBaseUrl() {
  const raw = process.env.SECUREVECTOR_ENGINE_ENDPOINT || process.env.SV_BASE_URL
    || process.env.SECUREVECTOR_URL || '';
  const baseUrl = raw || DEFAULT_ENGINE_URL;
  if (!raw || warnedEndpoint) return baseUrl;
  warnedEndpoint = true;
  try {
    const url = new URL(baseUrl);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (LOOPBACK_HOSTS.has(host)) return baseUrl;
    const clear = url.protocol !== 'https:' ? ' The connection is plain HTTP, so they travel in the clear.' : '';
    process.stderr.write(
      `[securevector] tool arguments and output are being sent to ${url.host}, which is not this machine.${clear}`
      + ' Unset SECUREVECTOR_ENGINE_ENDPOINT to keep everything local.\n',
    );
  } catch {
    process.stderr.write(
      `[securevector] SECUREVECTOR_ENGINE_ENDPOINT is "${raw}", which is not a URL. Falling back to the local app.\n`,
    );
    return DEFAULT_ENGINE_URL;
  }
  return baseUrl;
}

module.exports = {
  resolveBaseUrl,
  getJson, postJsonAndForget, fetchSyncedOverrides, evaluateEgress, reportAttempt,
  authHeaders, terminalHeaderFields, saveGuardReach, readGuardUnreachable, guardReachFile, DEFAULT_TIMEOUT_MS, EGRESS_TIMEOUT_MS, ATTEMPT_TIMEOUT_MS,
};
