#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * SecureVector Guard — Claude Code statusline emitter.
 *
 * Pulls a quick summary from the local SecureVector app and prints a
 * single one-line status to stdout. Designed to be wired into Claude
 * Code's `statusLine` setting (or shelled out from a user's existing
 * statusline script and appended).
 *
 * Example output:
 *   SecureVector Guard · 2 threats detected · 7d 5 tool calls (3 allow / 2 block) · 1.4M tok
 *
 * Tool-call counts use the dashboard's definitions over the same 7-day
 * window: tool calls = every audit row, allow = calls that ran (audit rows
 * minus tool-policy blocks), block = tool-policy blocks plus egress blocks.
 * The "7d" label is printed once and covers the counts and the tokens; an
 * app without the daily endpoint gives all-time counts, printed unlabelled.
 *
 * Architecture:
 *   - Stats + timeline are shared through a 15-second on-disk cache.
 *     Claude Code renders the statusline every few seconds in every open
 *     session, so fetching them on each render had the app answering the
 *     same two questions hundreds of times a minute; the counts they show
 *     do not need to be fresher than that.
 *   - Token usage is slow (~2–8 s — disk-scans Claude Code session
 *     transcripts) and lives behind a 5-minute on-disk cache.
 *   - When the token cache is stale, this script SPAWNS A DETACHED
 *     refresh process that updates the cache in the background and
 *     exits silently. The current invocation never waits for it; it
 *     renders with whatever the cache has (or omits the token segment
 *     entirely on the very first call after install).
 *   - A PID-based lock prevents multiple background refreshes from
 *     piling up against the single-worker FastAPI server.
 *
 * Contract:
 *   - Reads (and ignores) Claude Code statusline JSON from stdin.
 *   - Fails SILENTLY if the local app is unreachable.
 *   - No npm deps — only Node built-ins.
 */

'use strict';

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

// Through the shared resolver, like every other hook: it honours the unified
// SECUREVECTOR_ENGINE_ENDPOINT (this line used to read only the legacy
// SECUREVECTOR_URL, so the statusline stayed pointed at the local app while
// the rest of the plugin followed a self-host engine), and it names a host
// that is not this machine before anything is requested from it.
const { resolveBaseUrl, readGuardUnreachable } = require('../lib/client.js');

const BASE_URL = resolveBaseUrl();

// Foreground fetch budget — one deadline shared by all the fast endpoints.
const FAST_TIMEOUT_MS = 1500;
// Background refresh budget — generous because the token-usage handler
// can take 6+ s when the OS disk cache is cold.
const BG_REFRESH_TIMEOUT_MS = 30 * 1000;

const TOKEN_CACHE_TTL_MS = 5 * 60 * 1000;
const SV_DIR = path.join(os.homedir(), '.securevector');
const TOKEN_CACHE_FILE = path.join(SV_DIR, 'statusline-tokens.json');
const REFRESH_LOCK_FILE = path.join(SV_DIR, 'statusline-refresh.lock');

// Stats + timeline, shared by every session's statusline (see header).
const LIVE_CACHE_TTL_MS = 15 * 1000;
const LIVE_CACHE_FILE = path.join(SV_DIR, 'statusline-live.json');

function readLiveCache(now = Date.now()) {
  try {
    const obj = JSON.parse(fs.readFileSync(LIVE_CACHE_FILE, 'utf8'));
    if (obj && typeof obj.ts === 'number' && now - obj.ts >= 0 && now - obj.ts < LIVE_CACHE_TTL_MS) {
      return { stats: obj.stats || null, timeline: obj.timeline || null };
    }
  } catch { /* missing or unreadable: fetch */ }
  return null;
}

/** Keep only what buildLine reads: the counts, and each item's kind. */
function writeLiveCache(stats, timeline) {
  if (!stats && !timeline) return; // app unreachable: do not cache the miss
  const slim = {
    ts: Date.now(),
    stats: stats ? { total: stats.total, allowed: stats.allowed, blocked: stats.blocked, window: stats.window } : null,
    timeline: timeline && Array.isArray(timeline.items)
      ? { items: timeline.items.map((i) => ({ kind: i && i.kind })) }
      : null,
  };
  try {
    fs.mkdirSync(SV_DIR, { recursive: true });
    const tmp = `${LIVE_CACHE_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(slim), { mode: 0o600 });
    fs.renameSync(tmp, LIVE_CACHE_FILE);
  } catch { /* cache is opportunistic: ignore */ }
}

// Same lookback as the dashboard's default range and the token segment.
const COUNT_WINDOW_DAYS = 7;

function localDayKey(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

/**
 * Tool-call counts as the dashboard shows them.
 *   daily  — GET /api/tool-permissions/call-audit/daily?days=N
 *   egress — GET /api/egress/destinations?days=N
 *   stats  — GET /api/tool-permissions/call-audit/stats (fallback only,
 *            for an app without the daily endpoint)
 * Returns { total, allowed, blocked, window } or null when nothing was
 * fetched; window is "7d", or "all" for the all-time fallback. Egress blocks
 * are 7-day counts, so they are added only to the daily counts.
 */
function summarizeCounts(daily, egress, stats, now = Date.now(), days = COUNT_WINDOW_DAYS) {
  const egressBlocked = egress && Array.isArray(egress.destinations)
    ? egress.destinations.reduce((a, d) => a + (Number(d && d.blocked) || 0), 0)
    : 0;
  let total = null;
  let toolBlocked = 0;
  let window = '7d';
  if (daily && Array.isArray(daily.days)) {
    // The daily endpoint over-returns at the window edge; clamp to the last
    // N calendar days the way the dashboard does.
    const sinceDay = localDayKey(new Date(now - (days - 1) * 86400000));
    total = 0;
    for (const d of daily.days) {
      if (!d || !(String(d.day || '') >= sinceDay)) continue;
      const b = Number(d.blocked) || 0;
      total += b + (Number(d.allowed) || 0) + (Number(d.logged) || 0);
      toolBlocked += b;
    }
  } else if (stats && typeof stats.total === 'number') {
    total = stats.total;
    toolBlocked = Number(stats.blocked) || 0;
    window = 'all';
  }
  if (total === null) return null;
  return {
    total,
    allowed: Math.max(0, total - toolBlocked),
    blocked: toolBlocked + (window === '7d' ? egressBlocked : 0),
    window,
  };
}

function getJson(reqPath, timeoutMs) {
  return new Promise((resolve) => {
    let url;
    try { url = new URL(BASE_URL + reqPath); }
    catch { return resolve(null); }

    let settled = false;
    const finish = (v) => { if (!settled) { settled = true; resolve(v); } };

    const req = http.get(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        headers: { 'Accept': 'application/json' },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => {
          if (res.statusCode !== 200) return finish(null);
          try { finish(JSON.parse(body)); }
          catch { finish(null); }
        });
      }
    );
    req.on('error', () => finish(null));
    if (timeoutMs > 0) {
      setTimeout(() => { req.destroy(); finish(null); }, timeoutMs);
    }
  });
}

function fmtTokens(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + 'B';
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
  return String(n);
}

async function drainStdin() {
  // Claude Code passes a JSON blob (model, session_id, cwd, etc.) on
  // stdin. We don't use it yet but must drain to avoid EPIPE on the
  // host's writer. Cap the wait so non-CC invocations don't hang.
  return new Promise((resolve) => {
    let drained = false;
    const finish = () => { if (!drained) { drained = true; resolve(); } };
    process.stdin.on('data', () => {});
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    setTimeout(finish, 60);
  });
}

function readTokenCache() {
  try {
    const raw = fs.readFileSync(TOKEN_CACHE_FILE, 'utf8');
    const obj = JSON.parse(raw);
    if (obj && typeof obj.ts === 'number' && obj.value) {
      const age = Date.now() - obj.ts;
      return { value: obj.value, fresh: age < TOKEN_CACHE_TTL_MS };
    }
  } catch { /* missing or unreadable — ignore */ }
  return null;
}

function writeTokenCache(value) {
  try {
    fs.mkdirSync(SV_DIR, { recursive: true });
    fs.writeFileSync(
      TOKEN_CACHE_FILE,
      JSON.stringify({ ts: Date.now(), value }),
      { mode: 0o600 }
    );
  } catch { /* cache is opportunistic — ignore */ }
}

function tryAcquireRefreshLock() {
  try {
    fs.mkdirSync(SV_DIR, { recursive: true });
    if (fs.existsSync(REFRESH_LOCK_FILE)) {
      const pid = parseInt(fs.readFileSync(REFRESH_LOCK_FILE, 'utf8').trim(), 10);
      if (pid > 0) {
        try {
          process.kill(pid, 0); // signal 0 = existence check
          return false; // someone else is refreshing
        } catch { /* ESRCH — stale lock, fall through and reacquire */ }
      }
    }
    fs.writeFileSync(REFRESH_LOCK_FILE, String(process.pid), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

function releaseRefreshLock() {
  try { fs.unlinkSync(REFRESH_LOCK_FILE); } catch {}
}

function spawnBackgroundTokenRefresh() {
  try {
    const child = spawn(process.argv[0], [__filename, '--refresh-tokens'], {
      detached: true,
      stdio: 'ignore',
    });
    child.unref();
  } catch { /* best-effort */ }
}

async function refreshTokensMain() {
  if (!tryAcquireRefreshLock()) {
    return; // another refresh is already running
  }
  try {
    const tokens = await getJson(
      '/api/hooks/claude-code/token-usage',
      BG_REFRESH_TIMEOUT_MS
    );
    if (tokens && Array.isArray(tokens.daily)) writeTokenCache(tokens);
  } finally {
    releaseRefreshLock();
  }
}

// ANSI styling — cyan/red palette. Threats in red (alert), brand prefix +
// body in cyan, matching the host statusline's cyan accent. Block count is
// also red to mirror the threat signal. Disable with NO_COLOR=1
// (https://no-color.org).
const NO_COLOR = process.env.NO_COLOR === '1' || process.env.NO_COLOR === 'true';
const C = NO_COLOR
  ? { reset: '', boldCyan: '', cyan: '', red: '', dim: '' }
  : {
      reset: '\x1b[0m',
      boldCyan: '\x1b[1;36m',
      cyan: '\x1b[36m',
      red: '\x1b[31m',
      dim: '\x1b[2m',
    };

function buildLine(stats, tokens, timeline) {
  const tail = [];

  if (timeline && Array.isArray(timeline.items)) {
    const scans = timeline.items.filter((i) => i.kind === 'scan').length;
    if (scans > 0) {
      tail.push(`${C.red}${scans} threats detected${C.reset}`);
    }
  }

  // "7d" is printed once: on the counts when they are windowed, else on the
  // token segment.
  let labelled = false;
  if (stats && ((stats.total ?? 0) > 0 || (stats.blocked ?? 0) > 0)) {
    const a = stats.allowed ?? 0;
    const b = stats.blocked ?? 0;
    labelled = stats.window === '7d';
    tail.push(
      `${C.cyan}${labelled ? '7d ' : ''}${stats.total ?? 0} tool calls (${a} allow / ${C.reset}${C.red}${b} block${C.reset}${C.cyan})${C.reset}`
    );
  }

  if (tokens && Array.isArray(tokens.daily)) {
    // /token-usage returns up to 30 days; slice to the trailing 7 by
    // ISO date string (lexicographically sortable, sparse-safe).
    const last7 = [...tokens.daily]
      .sort((a, b) => (a.day || '').localeCompare(b.day || ''))
      .slice(-7);
    const total7d = last7.reduce(
      (sum, d) => sum + (d.input_tokens || 0) + (d.output_tokens || 0),
      0
    );
    if (total7d > 0) {
      tail.push(`${C.cyan}${labelled ? '' : '7d '}${fmtTokens(total7d)} tok${C.reset}`);
    }
  }

  if (tail.length === 0) return null;
  return `${C.boldCyan}SecureVector Guard${C.reset} ${C.dim}·${C.reset} ` + tail.join(` ${C.dim}·${C.reset} `);
}

async function statuslineMain() {
  await drainStdin();

  // The last decision request did not reach the app: say so instead of
  // showing counts that stopped updating.
  if (readGuardUnreachable()) {
    process.stdout.write('Guard not reachable\n');
    return;
  }

  // Fast endpoints: from the shared cache, else fetched. Sequential because the
  // local app's single uvicorn worker serialises requests; sequential
  // ordering avoids cheap calls queueing behind anything slow.
  let live = readLiveCache();
  if (!live) {
    // One deadline for every fast fetch, so a slow app costs at most
    // FAST_TIMEOUT_MS in total; a fetch with no time left is skipped.
    const deadline = Date.now() + FAST_TIMEOUT_MS;
    const timed = (p) => {
      const left = deadline - Date.now();
      return left > 0 ? getJson(p, left) : Promise.resolve(null);
    };
    const daily = await timed(`/api/tool-permissions/call-audit/daily?days=${COUNT_WINDOW_DAYS}`);
    const egress = await timed(`/api/egress/destinations?days=${COUNT_WINDOW_DAYS}`);
    const auditStats = daily ? null : await timed('/api/tool-permissions/call-audit/stats');
    const fetchedStats = summarizeCounts(daily, egress, auditStats);
    const fetchedTimeline = await timed('/api/replay/timeline?limit=200');
    writeLiveCache(fetchedStats, fetchedTimeline);
    live = { stats: fetchedStats, timeline: fetchedTimeline };
  }
  const { stats, timeline } = live;

  // Slow endpoint (token usage) is served from the cache only. If the
  // cache is stale or missing, kick off a detached background refresh
  // — we don't wait for it. The next render (≤ 5 s later in CC's
  // refreshInterval) will pick up the freshly-cached value.
  const cached = readTokenCache();
  const tokens = cached ? cached.value : null;
  if (!cached || !cached.fresh) {
    spawnBackgroundTokenRefresh();
  }

  if (!stats && !tokens && !timeline) return; // app unreachable — print nothing

  const line = buildLine(stats, tokens, timeline);
  if (line) process.stdout.write(line + '\n');
}

if (require.main === module) {
  const isRefreshMode = process.argv.includes('--refresh-tokens');
  const entry = isRefreshMode ? refreshTokensMain : statuslineMain;
  entry()
    .then(() => process.exit(0))
    .catch(() => process.exit(0));
} else {
  module.exports = { summarizeCounts, buildLine, FAST_TIMEOUT_MS };
}
