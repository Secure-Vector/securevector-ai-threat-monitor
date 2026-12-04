#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * preToolUse hook for Cursor's file tools: Read, Write and Delete.
 *
 * Sends the call to the local app's evaluate check, in the shape the Claude
 * Code hook uses (tool name, full input, working folder, session id), so the
 * app's action rules decide it: a private key read, a startup file write, a
 * delete outside the workspace. Shell and MCP calls have their own hooks
 * (beforeShellExecution, beforeMCPExecution) and are skipped here so a call
 * is never judged twice; hooks.json also limits the matcher to these tools.
 *
 * Payload (Cursor 3.32 agent host): { conversation_id, generation_id,
 * hook_event_name: "preToolUse", workspace_roots, tool_name, tool_input,
 * tool_use_id }. Read and Delete send { file_path }; Write sends
 * { file_path, content }. No top-level cwd: the first workspace root is the
 * working folder.
 *
 * Fail-open: any error, or an app that cannot be reached, prints an explicit
 * allow and exits 0.
 */

'use strict';

const { resolveBaseUrl } = require('../lib/client.js');
const { decideEgress, toCursorOutput, sessionIdFrom, readAllStdin } = require('../lib/decide.js');

const FILE_TOOLS = new Set(['Read', 'Write', 'Delete']);

// Past this size a write is sent as its path only, so a large write adds no
// upload to the decision.
const EVALUATE_INPUT_MAX_CHARS = 64 * 1024;

function evaluateInput(toolInput) {
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  let size = 0;
  try { size = JSON.stringify(input).length; } catch { size = Infinity; }
  if (size <= EVALUATE_INPUT_MAX_CHARS) return { input, trimmed: false };
  const out = {};
  if (typeof input.file_path === 'string') out.file_path = input.file_path;
  return { input: out, trimmed: true };
}

function cwdFrom(event) {
  if (event && typeof event.cwd === 'string' && event.cwd) return event.cwd;
  const roots = event && Array.isArray(event.workspace_roots) ? event.workspace_roots : [];
  const first = roots.find((r) => typeof r === 'string' && r);
  return first || process.env.CURSOR_PROJECT_DIR || null;
}

async function decideTool(event, baseUrl) {
  const toolName = event && typeof event.tool_name === 'string' ? event.tool_name : '';
  if (!FILE_TOOLS.has(toolName)) return { decision: 'allow' };
  const sent = evaluateInput(event.tool_input);
  return decideEgress(baseUrl, toolName, sent.input, sessionIdFrom(event), null, {
    cwd: cwdFrom(event), inputTrimmed: sent.trimmed,
  });
}

async function main() {
  let out = { permission: 'allow' };
  try {
    let event = {};
    try {
      const raw = await readAllStdin();
      event = raw ? JSON.parse(raw) : {};
    } catch {
      process.stdout.write(JSON.stringify(out));
      return;
    }
    out = toCursorOutput(await decideTool(event, resolveBaseUrl()));
  } catch {
    out = { permission: 'allow' };
  }
  process.stdout.write(JSON.stringify(out));
}

if (require.main === module) {
  main();
}

module.exports = { decideTool, evaluateInput, cwdFrom, FILE_TOOLS };
