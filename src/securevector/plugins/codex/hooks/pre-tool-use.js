#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * PreToolUse hook handler for the SecureVector Guard plugin.
 *
 * Flow per invocation:
 *   1. Read the host's tool-call event JSON from stdin.
 *   2. Extract tool_name; normalize via lib/normalize (mcp__server__tool → candidates).
 *   3. Fetch synced overrides from the local app (100ms timeout, fail-open).
 *   4. Look up the first matching candidate. Map effect → permissionDecision:
 *        allow  → "allow"
 *        deny   → "deny"
 *        prompt → "ask"
 *   5. Print the decision JSON to stdout.
 *
 * Fail-open invariant (locked decision #5): any error path — unreachable
 * local app, timeout, malformed response, unknown effect — emits
 * `{permissionDecision: "allow"}` and the tool call proceeds. The whole
 * point of fail-open is that a broken / stopped local app cannot block
 * the host CLI.
 *
 * Both MCP and built-in (Bash / Edit / Read / etc.) tool names route
 * through `normalize()` to lookup candidates and the same synced-rule
 * lookup path. Unknown names short-circuit to allow.
 *
 * Zero npm deps. Native Node 18+.
 */

'use strict';

const { normalize } = require('../lib/normalize.js');
const { resolveBaseUrl, fetchSyncedOverrides, postJsonAndForget, evaluateEgress } = require('../lib/client.js');
const { redactForScan } = require('../lib/redact.js');

const EFFECT_TO_DECISION = Object.freeze({
  allow: 'allow',
  deny: 'deny',
  prompt: 'ask',
});

const ALLOW = Object.freeze({ decision: 'allow' });
const ARGS_PREVIEW_LIMIT = 8192; // 8 KB, redacted; the app redacts and caps again on write
const RUNTIME_KIND = 'codex';


/**
 * Pure decision logic: given normalized tool candidates and the local app's
 * synced-overrides response, return an internal decision object. The host's
 * exact wire format is applied later by `toHookOutput`.
 *
 * @param {string[]} candidates  Output of lib/normalize.js (may be empty).
 * @param {{synced?: Array<{tool_id: string, effect: string, reason?: string}>} | null} overrides
 * @returns {{decision: 'allow'|'deny'|'ask', reason?: string}}
 */
function decideFromOverrides(candidates, overrides, sessionId = null) {
  if (!Array.isArray(candidates) || candidates.length === 0) return ALLOW;
  if (!overrides || !Array.isArray(overrides.synced) || overrides.synced.length === 0) {
    return ALLOW;
  }

  // Case-insensitive index. Cloud-pushed and local-UI rules may store
  // `tool_id` in any casing (e.g. lowercase `read`) while normalize()
  // emits canonical PascalCase built-ins (`Read`). Keying by lowercase
  // stops a deny rule from silently failing open on a casing mismatch.
  // First-seen-wins is preserved per lowercased key.
  const byToolId = new Map();
  for (const row of overrides.synced) {
    if (row && typeof row.tool_id === 'string') {
      // A session-scoped JIT grant only applies inside the session it was
      // approved for. Skip at index time: grants are emitted first, so an
      // unskipped non-matching grant would win first-seen-wins and shadow
      // the deny it overrides — silently allowing other sessions.
      if (row.source === 'jit_grant' && row.session_id
          && row.session_id !== sessionId) continue;
      // The response rung marker is read by its own check, never as a rule.
      if (row.source === RUNG_MARKER_SOURCE) continue;
      const key = row.tool_id.toLowerCase();
      if (!byToolId.has(key)) byToolId.set(key, row);
    }
  }

  // Candidates are ordered most-specific-first (prefixed before bare).
  // Per-run limit rows (#203) are keyed '*' and apply to every tool. Checked
  // ahead of the candidates so a tool-specific allow cannot bypass a run
  // stop. The sanctioned lift (a run exemption) suppresses these rows
  // server-side, so any '*' row that arrives is meant to act.
  const runRow = byToolId.get('*');
  if (runRow) {
    const runMapped = EFFECT_TO_DECISION[runRow.effect];
    if (runMapped && runMapped !== 'allow') {
      return {
        decision: runMapped,
        reason: typeof runRow.reason === 'string' && runRow.reason.length > 0
          ? runRow.reason
          : 'Per-run limit reached',
        toolId: candidates[0],
        requestable: runRow.requestable === true,
      };
    }
  }

  for (const cand of candidates) {
    const match = byToolId.get(cand.toLowerCase());
    if (!match) continue;
    const mapped = EFFECT_TO_DECISION[match.effect];
    if (!mapped) return ALLOW; // unknown effect → fail-open
    if (mapped === 'allow') return ALLOW;
    return {
      decision: mapped,
      reason: typeof match.reason === 'string' && match.reason.length > 0
        ? match.reason
        : `Tool ${cand} matched policy with effect ${match.effect}`,
      // toolId is the matched candidate (most-specific). Exposed on the
      // non-allow path so the entry-point can audit the deny with the
      // canonical tool_id without re-running normalize().
      toolId: cand,
      // Policy-marked requestable deny → the entry-point files a JIT
      // access request and tells the agent a human can approve it.
      requestable: match.requestable === true,
    };
  }
  return ALLOW;
}


/**
 * Map a PreToolUse decision to the audit-row `action` value. Mirrors
 * effectToAction in post-tool-use.js so block-from-PreToolUse and
 * block-from-PostToolUse hash-chain rows are indistinguishable when
 * filtering the audit log by `action`.
 */
function decisionToAuditAction(decision) {
  switch (decision) {
    case 'deny': return 'block';
    case 'ask':  return 'log_only';
    default:     return 'allow';
  }
}


/**
 * Build the fire-and-forget audit payload for a denied (or asked) call.
 *
 * Why this exists: PostToolUse only fires after a successful tool
 * execution. When PreToolUse denies, the tool never runs and PostToolUse
 * never fires — so without auditing here, blocked attempts leave NO
 * audit trail. That's a real observability gap (denied calls are the
 * highest-value security events). This closes it by writing the row
 * before returning the deny decision.
 *
 * Args preview uses the same shared redactForScan + 8 KB cap as
 * post-tool-use, so block rows and allow rows look identical apart from
 * the action.
 */
function buildAuditBody(toolName, toolId, toolInput, decision, reason, sessionId) {
  let argsPreview = null;
  try {
    if (toolInput !== undefined && toolInput !== null) {
      const raw = typeof toolInput === 'string' ? toolInput : JSON.stringify(toolInput);
      argsPreview = redactForScan(raw).slice(0, ARGS_PREVIEW_LIMIT);
    }
  } catch { /* swallow — empty preview is acceptable */ }
  return {
    tool_id: toolId,
    function_name: toolName,
    action: decisionToAuditAction(decision),
    risk: null,
    reason: typeof reason === 'string' && reason.length > 0 ? reason : null,
    is_essential: false,
    args_preview: argsPreview,
    runtime_kind: RUNTIME_KIND,
    session_id: sessionId || null,
  };
}


/**
 * Wrap an internal decision in Codex's PreToolUse output format.
 *
 * Codex's PreToolUse contract is stricter than Claude Code's
 * (verified empirically against the
 * `codex-rs/hooks/src/engine/output_parser.rs` validator):
 *
 *   - "allow" is only valid when paired with `updatedInput` (input
 *     rewriting). Emitting bare `permissionDecision: "allow"` fails
 *     with `unsupported permissionDecision:allow`. To express an
 *     implicit allow we omit `permissionDecision` entirely — Codex
 *     treats the absence as proceed.
 *   - "ask" is unsupported. We convert to "deny" with a clarifying
 *     reason so a policy that says "prompt the user" blocks instead
 *     of silently allowing (safer side of the precedence chain).
 *   - "deny" requires a non-empty `permissionDecisionReason`. We
 *     fall back to a generic reason when the policy didn't supply
 *     one, otherwise Codex would mark the response invalid.
 *
 * Wire shape:
 *
 *   { hookSpecificOutput: { hookEventName: "PreToolUse",
 *                           permissionDecision?: "deny",
 *                           permissionDecisionReason?: "..." } }
 *
 * @param {{decision: 'allow'|'deny'|'ask', reason?: string}} d
 */
// Branded prefix shown to the host CLI on every deny reason. Codex's
// TUI surfaces the raw `permissionDecisionReason` string ("feedback:
// <reason>") with no indication of which hook produced it — without a
// prefix, a developer using Codex sees "User-set local override" and
// has no idea SecureVector Guard is the enforcer. Prefixing here makes
// the source unambiguous in every deny banner.
const REASON_PREFIX = 'SecureVector Guard';

function _brand(reason) {
  // Idempotent: don't double-prefix on reasons we already branded
  // (e.g. when the user crafts a reason that already starts with our
  // tag).
  return reason.startsWith(REASON_PREFIX + ':')
    ? reason
    : `${REASON_PREFIX}: ${reason}`;
}

function toHookOutput(d) {
  if (d.decision === 'allow') {
    return { hookSpecificOutput: { hookEventName: 'PreToolUse' } };
  }
  const reasonProvided = typeof d.reason === 'string' && d.reason.length > 0;
  if (d.decision === 'ask') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: _brand(
          reasonProvided
            ? `${d.reason} (Codex doesn't support 'ask'; treating as deny)`
            : "Policy requested user prompt; Codex doesn't support 'ask', treating as deny.",
        ),
      },
    };
  }
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: _brand(reasonProvided ? d.reason : 'Blocked by policy.'),
    },
  };
}


/**
 * Async decision: normalize → fetch overrides → decide.
 *
 * @param {string} toolName  Host-supplied tool name (mcp__server__tool or built-in).
 * @param {string} baseUrl   Local app base URL.
 * @returns {Promise<{permissionDecision: 'allow'|'deny'|'ask', message?: string}>}
 */
// --- Response rung step-up marker -------------------------------------------
//
// Mirrors marker_kind in securevector/app/services/response_rungs.py, which
// check_policy uses; keep the two in step.

const RUNG_MARKER_SOURCE = 'rung_marker';

function findRungMarker(overrides, sessionId) {
  if (!sessionId || !overrides || !Array.isArray(overrides.synced)) return null;
  for (const row of overrides.synced) {
    if (row && row.source === RUNG_MARKER_SOURCE && row.session_id === sessionId
        && row.step_up && typeof row.step_up === 'object' && !Array.isArray(row.step_up)) {
      return row;
    }
  }
  return null;
}

function rungIneligible(name) {
  if (typeof name !== 'string') return true;
  const low = name.trim().toLowerCase();
  return !low || low.includes('*') || low.startsWith('egress:') || low.startsWith('sv.')
    || low.startsWith('securevector:') || low.startsWith('mcp__securevector__');
}

// The spellings that name one tool exactly: the full id, lower case, and
// for `mcp__s__t` also `s:t`. Never the bare `t`: a tool on another server
// with the same short name is a different tool.
function nameForms(name) {
  const low = String(name).trim().toLowerCase();
  const forms = new Set([low]);
  if (low.startsWith('mcp__')) {
    const rest = low.slice(5);
    const idx = rest.indexOf('__');
    if (idx > 0 && rest.slice(idx + 2)) forms.add(`${rest.slice(0, idx)}:${rest.slice(idx + 2)}`);
  }
  return forms;
}

function collectStrings(value, out, depth) {
  if (depth > 8 || out.length > 2000) return;
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) collectStrings(v, out, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      out.push(String(k));
      collectStrings(v, out, depth + 1);
    }
  }
}

function inputText(toolInput) {
  const out = [];
  collectStrings(toolInput, out, 0);
  return out.join('\n').slice(0, 65536);
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasRuleRow(candidates, overrides, sessionId) {
  if (!overrides || !Array.isArray(overrides.synced)) return false;
  const keys = new Set();
  for (const row of overrides.synced) {
    if (!row || typeof row.tool_id !== 'string') continue;
    if (row.source === 'jit_grant' && row.session_id && row.session_id !== sessionId) continue;
    if (row.source === RUNG_MARKER_SOURCE) continue;
    keys.add(row.tool_id.toLowerCase());
  }
  return candidates.some((c) => keys.has(String(c).toLowerCase()));
}

/**
 * Why an allowed call waits for approval under the marker, or null: a
 * dangerous path or environment key in the input, or a tool the session's
 * baseline has not seen that no rule row names. Never for the app's own
 * tools, and never for a tool this session already has a rung grant for.
 */
function stepUpFromMarker(toolName, toolInput, marker, matchedRow) {
  if (!marker || typeof marker !== 'object' || rungIneligible(toolName)) return null;
  const sp = marker.step_up;
  if (!sp || typeof sp !== 'object' || Array.isArray(sp)) return null;
  const strs = (key) => (Array.isArray(sp[key])
    ? sp[key].filter((x) => typeof x === 'string' && x) : null);
  const forms = nameForms(toolName);
  const granted = new Set();
  for (const g of strs('granted') || []) for (const f of nameForms(g)) granted.add(f);
  for (const f of forms) if (granted.has(f)) return null;
  const text = inputText(toolInput);
  if (text) {
    const low = text.toLowerCase();
    if ((strs('paths') || []).some((p) => low.includes(p.toLowerCase()))) return 'sensitive_path';
    for (const k of strs('env_keys') || []) {
      if (new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(k)}(?![A-Za-z0-9_])`).test(text)) return 'sensitive_env';
    }
  }
  const known = strs('known_tools');
  if (known !== null && !matchedRow) {
    const knownForms = new Set();
    for (const k of known) for (const f of nameForms(k)) knownForms.add(f);
    let seen = false;
    for (const f of forms) if (knownForms.has(f)) seen = true;
    if (!seen) return 'new_tool';
  }
  return null;
}


/**
 * Tools that can reach the network. Everything else short-circuits before any
 * egress round-trip. Kept in sync with NETWORK_CAPABLE_BUILTINS in
 * core/egress/destinations.py.
 */
const NETWORK_CAPABLE = new Set([
  'webfetch', 'websearch', 'bash', 'powershell',
  // Runtimes name their shell tool differently; this must stay a superset.
  // Mirrors NETWORK_CAPABLE_BUILTINS in core/egress/destinations.py.
  'shell', 'exec', 'terminal', 'run_terminal_cmd', 'runcommand', 'execute_command',
]);

function isNetworkCapable(toolName) {
  const n = String(toolName || '').toLowerCase();
  // A remote MCP server is an egress proxy: only its endpoint is observable
  // from here, but that endpoint still belongs on the record.
  return NETWORK_CAPABLE.has(n) || n.startsWith('mcp__');
}

/**
 * Tools the app's action rules judge: the shell ("Bash") and apply_patch,
 * Codex's one file-writing tool. Codex has no file read tool; reads go
 * through the shell. Sent to the same evaluate check with the session's
 * working folder.
 */
const ACTION_CHECKED = new Set(['bash', 'apply_patch']);

function needsEvaluate(toolName) {
  return isNetworkCapable(toolName) || ACTION_CHECKED.has(String(toolName || '').toLowerCase());
}

// Past this size a patch is sent as its file header lines only, so a large
// write adds no upload to the decision; the app judges the paths.
const EVALUATE_INPUT_MAX_CHARS = 64 * 1024;
const PATCH_HEADER = /^\*\*\* (?:Add File|Update File|Delete File|Move to): .*$/gm;

function evaluateInput(toolName, toolInput) {
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  if (String(toolName || '').toLowerCase() !== 'apply_patch') return { input, trimmed: false };
  let size = 0;
  try { size = JSON.stringify(input).length; } catch { size = Infinity; }
  if (size <= EVALUATE_INPUT_MAX_CHARS) return { input, trimmed: false };
  const text = typeof input.command === 'string' ? input.command : '';
  return { input: { command: (text.match(PATCH_HEADER) || []).join('\n') }, trimmed: true };
}

async function decide(toolName, baseUrl, sessionId = null, toolInput = null, cwd = null) {
  const candidates = normalize(toolName);
  // Tool-permission rules key off the tool NAME. Egress rules key off the
  // DESTINATION, so a tool with no name-based rule can still be denied for
  // where it points — the egress check must run even with no candidates.
  if (candidates.length > 0) {
    const overrides = await fetchSyncedOverrides(baseUrl, RUNTIME_KIND, { sessionId });
    const decision = decideFromOverrides(candidates, overrides, sessionId);
    // A name-based deny already stops the call; evaluating egress on top would
    // add latency and a duplicate audit row for a call that never happens.
    if (decision.decision !== 'allow') return decision;
    // Response rung 3 (active mode): the app sends this session a marker row
    // with the checks that need the call in hand. An allowed call it matches
    // waits for a human approval through the usual request flow.
    // A malformed marker is ignored; the rest of the decision still runs.
    let held = false;
    let marker = null;
    try {
      marker = findRungMarker(overrides, sessionId);
      held = Boolean(marker && stepUpFromMarker(
        toolName, toolInput, marker, hasRuleRow(candidates, overrides, sessionId)));
    } catch {
      held = false;
    }
    if (held) {
      return {
        decision: 'deny',
        reason: typeof marker.reason === 'string' && marker.reason
          ? marker.reason : 'This session is at step-up: this call needs a human approval',
        toolId: candidates[0],
        requestable: true,
      };
    }
  }
  return decideEgress(toolName, toolInput, baseUrl, sessionId, cwd);
}


/**
 * Second gate: does this call's network destination violate the egress policy?
 * Fail-open on every error path, consistent with the fail-open invariant.
 */
async function decideEgress(toolName, toolInput, baseUrl, sessionId, cwd = null) {
  if (!needsEvaluate(toolName)) return ALLOW;
  try {
    const sent = evaluateInput(toolName, toolInput);
    const body = {
      tool_name: toolName,
      tool_input: sent.input,
      runtime_kind: RUNTIME_KIND,
      session_id: sessionId,
    };
    if (sent.trimmed) body.input_trimmed = true;
    if (typeof cwd === 'string' && cwd) body.cwd = cwd;
    const result = await evaluateEgress(baseUrl, body);
    if (!result || result.action !== 'block') return ALLOW;
    const top = Array.isArray(result.verdicts)
      ? result.verdicts.find((v) => v && v.action === 'block')
      : null;
    let reason = (top && top.reason) || result.reason || 'Blocked by egress policy';
    if ((result.decision === 'stop' || result.decision === 'hold') && typeof result.title === 'string') {
      // An action rule: the title and reason, then how to allow it.
      const how = typeof result.how_to_allow === 'string' ? result.how_to_allow : (top && top.remediation) || '';
      reason = `${result.title}: ${(top && top.reason) || ''}`.trim() + (how ? `\n${how}` : '');
    } else if (top && top.remediation) reason += ` ${top.remediation}`;
    return {
      decision: 'deny',
      reason,
      toolId: toolName,
      // Egress denies are not JIT-requestable in v1: a JIT grant is keyed on
      // tool_id, which would open the tool for every host rather than the one
      // under review.
      requestable: false,
      egress: true,
    };
  } catch {
    return ALLOW;
  }
}


// --- stdin/stdout adapter (entry point) ---------------------------------

async function readAllStdin() {
  let buf = '';
  for await (const chunk of process.stdin) buf += chunk;
  return buf;
}

async function main() {
  let event = {};
  try {
    const raw = await readAllStdin();
    event = raw ? JSON.parse(raw) : {};
  } catch {
    process.stdout.write(JSON.stringify(toHookOutput(ALLOW)));
    return;
  }
  const toolName = (event && (event.tool_name || event.toolName)) || '';
  const baseUrl = resolveBaseUrl();
  const sessionId = (event && (event.session_id || event.sessionId)) || null;
  const toolInputForCall = (event && (event.tool_input || event.toolInput)) || null;
  const cwd = (event && typeof event.cwd === 'string' && event.cwd) || null;
  let decision = ALLOW;
  try {
    decision = await decide(toolName, baseUrl, sessionId, toolInputForCall, cwd);
  } catch {
    decision = ALLOW;
  }
  // Audit blocked attempts here — PostToolUse never fires on deny so
  // without this the chain has no record of the highest-value events.
  // Fire-and-forget: a slow / unreachable local app cannot delay the
  // decision return below. The enforcement decision was already
  // computed above; this is purely the audit row.
  // Egress denies are already persisted server-side (one row per
  // destination in egress_audit). Posting here too would double-count.
  if (decision.decision === 'deny' && decision.toolId && !decision.egress) {
    const toolInput = toolInputForCall;
    postJsonAndForget(
      `${baseUrl}/api/tool-permissions/call-audit`,
      buildAuditBody(toolName, decision.toolId, toolInput, decision.decision, decision.reason, sessionId),
    );
    // Requestable deny → file a JIT access request (fire-and-forget; the
    // server dedupes per tool+runtime+session and caps the queue) and tell
    // the agent a human can approve it. The deny itself stands — access
    // only opens after approval flips a time-boxed grant into the
    // overrides this hook reads on its next call.
    if (decision.requestable) {
      postJsonAndForget(`${baseUrl}/api/jit/requests`, {
        tool_id: decision.toolId,
        function_name: toolName,
        runtime_kind: RUNTIME_KIND,
        session_id: sessionId,
      });
      decision = {
        ...decision,
        reason: `${decision.reason} — an access request was filed; a human can approve ` +
          'time-boxed access in SecureVector → Tool Permissions.',
      };
    }
  }
  process.stdout.write(JSON.stringify(toHookOutput(decision)));
}

if (require.main === module) {
  main();
}

module.exports = {
  needsEvaluate,
  evaluateInput,
  decide,
  decideFromOverrides,
  stepUpFromMarker,
  findRungMarker,
  toHookOutput,
  decisionToAuditAction,
  buildAuditBody,
  EFFECT_TO_DECISION,
  ARGS_PREVIEW_LIMIT,
  RUNTIME_KIND,
};
