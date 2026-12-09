// SPDX-License-Identifier: Apache-2.0
/**
 * Shared allow/deny/ask decision logic for the Cursor Guard plugin.
 *
 * Cursor splits enforcement across two event-typed hooks
 * (beforeShellExecution, beforeMCPExecution) that need IDENTICAL decision
 * semantics, so the logic lives here once instead of being duplicated per
 * script. The decision pipeline is the same as every other Guard plugin:
 * normalize the tool name into candidates → fetch synced overrides for
 * runtime "cursor" (100ms timeout, fail-open) → first candidate match wins.
 *
 * Output is Cursor's hook contract (cursor.com/docs/agent/hooks):
 *   { permission: "allow"|"deny"|"ask", user_message?, agent_message? }
 * `user_message` is shown to the human; `agent_message` goes back to the
 * model so it can route around the block. Cursor is fail-OPEN by default
 * (exit codes other than 0/2 proceed), which matches locked decision #5 —
 * but every hook still always exits 0 with an explicit permission so
 * behaviour never depends on the host's failure default.
 */

'use strict';

const { fetchSyncedOverrides, postJsonAndForget, evaluateEgress } = require('./client.js');
const { redactForScan } = require('./redact.js');

const DEFAULT_BASE_URL = 'http://127.0.0.1:8741';
const ALLOW = Object.freeze({ decision: 'allow' });
const ARGS_PREVIEW_LIMIT = 8192; // 8 KB, redacted; the app redacts and caps again on write
const RUNTIME_KIND = 'cursor';
const REASON_PREFIX = 'SecureVector Guard';

const EFFECT_TO_DECISION = Object.freeze({
  allow: 'allow',
  deny: 'deny',
  prompt: 'ask',
});

/**
 * Pure decision logic: candidates × synced overrides → internal decision.
 * Case-insensitive index, first-seen-wins per lowercased tool_id; candidate
 * order (most-specific-first) decides precedence.
 */
function decideFromOverrides(candidates, overrides, sessionId = null) {
  if (!Array.isArray(candidates) || candidates.length === 0) return ALLOW;
  if (!overrides || !Array.isArray(overrides.synced) || overrides.synced.length === 0) {
    return ALLOW;
  }
  const byToolId = new Map();
  for (const row of overrides.synced) {
    if (row && typeof row.tool_id === 'string') {
      // A session-scoped JIT grant only applies inside the session it was
      // approved for. Skip at index time: grants are emitted first, so an
      // unskipped non-matching grant would win first-seen-wins and shadow
      // the deny it overrides — silently allowing other sessions.
      if (row.source === 'jit_grant' && row.session_id
          && row.session_id !== sessionId) continue;
      const key = row.tool_id.toLowerCase();
      if (!byToolId.has(key)) byToolId.set(key, row);
    }
  }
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
      toolId: cand,
      // Policy-marked requestable deny → the hook files a JIT access
      // request and tells the agent a human can approve it.
      requestable: match.requestable === true,
    };
  }
  return ALLOW;
}

/** Async decision for a candidate list. fetchSyncedOverrides fails open. */
async function decideForCandidates(candidates, baseUrl, sessionId = null) {
  if (!Array.isArray(candidates) || candidates.length === 0) return ALLOW;
  const overrides = await fetchSyncedOverrides(baseUrl, RUNTIME_KIND, { sessionId });
  return decideFromOverrides(candidates, overrides, sessionId);
}

/**
 * On a requestable deny: file a JIT access request (fire-and-forget; the
 * server dedupes per tool+runtime+session and caps the queue) and return the
 * decision with the "you can request access" hint appended. The deny stands —
 * access only opens after a human approves a time-boxed grant in the local
 * web UI, which surfaces in the overrides this plugin reads on later calls.
 */
function maybeFileJitRequest(baseUrl, toolName, d, sessionId) {
  if (d.decision !== 'deny' || !d.requestable || !d.toolId) return d;
  try {
    postJsonAndForget(`${baseUrl}/api/jit/requests`, {
      tool_id: d.toolId,
      function_name: toolName,
      runtime_kind: RUNTIME_KIND,
      session_id: sessionId || null,
    });
  } catch { /* best-effort */ }
  return {
    ...d,
    reason: `${d.reason} — an access request was filed; a human can approve ` +
      'time-boxed access in SecureVector → Tool Permissions.',
  };
}

function _brand(reason) {
  return reason.startsWith(REASON_PREFIX + ':') ? reason : `${REASON_PREFIX}: ${reason}`;
}

/**
 * Wrap an internal decision in Cursor's snake_case output shape. An explicit
 * `permission: "allow"` is always emitted (never an empty object) so the
 * allow path is unambiguous regardless of the host's defaults.
 */
function toCursorOutput(d) {
  if (d.decision === 'allow') {
    return { permission: 'allow' };
  }
  const reason = typeof d.reason === 'string' && d.reason.length > 0
    ? d.reason
    : (d.decision === 'ask' ? 'Policy requires manual approval.' : 'Blocked by policy.');
  return {
    permission: d.decision,
    user_message: _brand(reason),
    // The agent gets the same branded reason so it can explain the block
    // and try a policy-compliant alternative instead of retrying blind.
    agent_message: _brand(reason),
  };
}

/** Map a decision to the audit-row `action`. */
function decisionToAuditAction(decision) {
  switch (decision) {
    case 'deny': return 'block';
    case 'ask':  return 'log_only';
    default:     return 'allow';
  }
}

/**
 * Build the fire-and-forget audit payload for a denied/asked call. The
 * after* hooks never fire when a before* hook denies, so without this the
 * highest-value security events (blocked attempts) leave no audit trail.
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

/** POST the deny/ask audit row, best-effort. */
function auditDecision(baseUrl, toolName, toolInput, d, sessionId) {
  if (d.decision === 'allow' || !d.toolId) return;
  try {
    postJsonAndForget(
      `${baseUrl}/api/tool-permissions/call-audit`,
      buildAuditBody(toolName, d.toolId, toolInput, d.decision, d.reason, sessionId),
    );
  } catch { /* swallow — audit is best-effort, must not affect the decision */ }
}

/** Cursor's common base fields carry conversation_id; use it as session id. */
function sessionIdFrom(event) {
  if (!event || typeof event !== 'object') return null;
  for (const key of ['conversation_id', 'session_id', 'conversationId', 'sessionId']) {
    if (typeof event[key] === 'string' && event[key].length > 0) return event[key];
  }
  return null;
}

async function readAllStdin() {
  let buf = '';
  for await (const chunk of process.stdin) buf += chunk;
  return buf;
}


/**
 * Egress gate: does this call's network destination violate the policy?
 *
 * Cursor's hook model has no tool name on the shell/MCP events — the event
 * type IS the tool — so callers pass the synthesized name and the payload the
 * server-side extractor needs (`{command}` for shell, an endpoint for MCP).
 *
 * Fail-open on every error path, matching the rest of this plugin. A policy
 * that opted into fail-closed is enforced server-side, where the policy lives.
 */
async function decideEgress(baseUrl, toolName, toolInput, sessionId, mcpEndpoint, opts = {}) {
  try {
    const body = {
      tool_name: toolName,
      tool_input: toolInput || {},
      runtime_kind: RUNTIME_KIND,
      session_id: sessionId,
      mcp_endpoint: mcpEndpoint || null,
    };
    // The working folder lets the app's action rules resolve relative paths;
    // input_trimmed says a large write was sent as its path only.
    if (opts && typeof opts.cwd === 'string' && opts.cwd) body.cwd = opts.cwd;
    if (opts && opts.inputTrimmed) body.input_trimmed = true;
    const result = await evaluateEgress(baseUrl, body);
    if (!result || result.action !== 'block') return { decision: 'allow' };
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
      // A JIT grant is keyed on tool_id, which would open the tool for every
      // host rather than the destination under review. Not requestable in v1.
      requestable: false,
      egress: true,
    };
  } catch {
    return { decision: 'allow' };
  }
}

module.exports = {
  decideEgress,
  decideFromOverrides,
  decideForCandidates,
  maybeFileJitRequest,
  toCursorOutput,
  decisionToAuditAction,
  buildAuditBody,
  auditDecision,
  sessionIdFrom,
  readAllStdin,
  ALLOW,
  EFFECT_TO_DECISION,
  ARGS_PREVIEW_LIMIT,
  RUNTIME_KIND,
  DEFAULT_BASE_URL,
};
