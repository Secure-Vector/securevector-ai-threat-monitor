"""Approval requests for sessions the app did not launch ("terminal sessions").

A session started in a normal terminal has no hook token, so its session id
proves nothing. A hold for such a session may still file a request when the
approval is bound to the exact call:

- The request is marked ``origin = "terminal"`` and its fingerprint covers
  the agent tool, the tool, the full input and the working folder.
- The only grant is "Allow once" (enforced by the repository). It releases
  that exact call for that session id one time, within ``ONCE_MINUTES``.
- Terminal requests come from their own pool: at most ``SESSION_PENDING``
  pending per session id (a new request is refused at the cap, the oldest is
  never evicted), ``TOTAL_PENDING`` pending in total and ``FILED_PER_HOUR``
  filed per hour. They never count against app-launched sessions' limits.
- A call whose input the hook trimmed cannot be approved: two contents would
  share one fingerprint.
- A call the person denied stays blocked for the rest of the session. The
  key is the denied request row (session id and fingerprint), so it lasts
  as long as that session id is used, including across an app restart; a
  timeout, a restart expiry or a session close is not a person's deny.
- The text shown for a request, and the per-session list used for the
  "Similar to an earlier request." cue (one hour), are kept in memory only
  and are cleared on restart.
- A call larger than 64 KB cannot be approved "once", like a trimmed one.
- What the person reads is built here from the call and held in memory
  only, with the pending request. The stored row keeps the redacted preview
  and the fingerprint. After a restart a pending terminal request expires.

A plugin that sends no session id gets a plain block: nothing is filed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import ntpath
import posixpath
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from securevector.app.database.repositories.jit_access import ORIGIN_TERMINAL, JitAccessRepository
from securevector.app.utils.loop_safe import LoopSafeLock

logger = logging.getLogger(__name__)

ORIGIN = ORIGIN_TERMINAL
SESSION_PENDING = 8
TOTAL_PENDING = 12
FILED_PER_HOUR = 30
DISPLAY_CHARS = 4000

LABEL = "Terminal session"
TOO_LARGE = "This call is too large to approve from here."
DENIED_EARLIER = "The person denied this earlier in the session."
RESTARTED = "The app restarted. Ask again."
RUNS_FILE = "This runs a file. Its contents can change before it runs."
HIDDEN_REMOVED = "Hidden characters were removed."
FOLDER_UNKNOWN = "The working folder is unknown."
SECRET_HIDDEN = "Some text is hidden because it looks like a secret."

# The full call text is kept in memory up to this size; a larger call
# cannot be approved "once" (like a trimmed one).
FULL_CHARS = 64 * 1024
CONTENT_PREVIEW_CHARS = 2000
FIELD_CHARS = 200
SIMILAR_CHARS = 12
RECENT_SECONDS = 3600
_RECENT_PER_SESSION = 50
_RECENT_SESSIONS = 500
_DESCRIPTION_KEYS = frozenset({"description"})
_WORKDIR_KEYS = ("workdir", "cwd", "working_directory", "Cwd")
_CONTENT_KEYS = frozenset({"content", "contents", "new_string", "old_string", "new_source", "patch",
                           "edits", "text", "diff"})
# Terminal requests are decided only in the app on this machine: never
# through cloud or remote approval.
LOCAL_ONLY = "Approve terminal session requests in the app on this machine."
# No dialog, no Touch ID and no notification on this install (a headless
# web install): nothing a program here cannot also answer, so a terminal
# session request is never filed or approved.
NO_PERSON_CHANNEL = "Terminal session requests need SecureVector's own window or a system prompt on this computer."

# decided_by values that are not a person's deny.
_NOT_A_PERSON = ("timeout", "session_limit", "auto-expiry", "restart", "not_needed")
_RESTART_BY = "restart"

# File tools whose content the Claude Code and OpenCode hooks drop above
# 64 KB, sending the path only.
_CONTENT_TOOLS = frozenset({
    "write", "edit", "multiedit", "notebookedit", "write_file", "edit_file", "create_file",
    "apply_patch", "str_replace_based_edit_tool", "str_replace_editor", "patch",
})
_PATH_KEYS = frozenset({"file_path", "path", "notebook_path", "filePath"})

# Facts reasons for a command that runs a file by name (a script, a sourced
# file, a build file or a package script).
_RUNS_FILE_REASONS = frozenset({"script_file", "build_tool", "package_script"})

_DISPLAY_LIMIT = 64
_DISPLAY: "OrderedDict[str, dict]" = OrderedDict()
# Per session: (time, request id, text) of requests filed in the last hour,
# for the "Similar to an earlier request." cue.
_RECENT: "OrderedDict[str, list]" = OrderedDict()
# Evaluations run on several worker threads: the two maps above are read and
# written under this lock (dictionary work only).
_MEMORY_LOCK = threading.RLock()


def _reset_memory() -> None:
    with _MEMORY_LOCK:
        _DISPLAY.clear()
        _RECENT.clear()


# --- the call's identity ----------------------------------------------------------------


def normal_cwd(cwd: Any) -> Optional[str]:
    """The working folder in one spelling, or None when the hook sent none."""
    if not isinstance(cwd, str) or not cwd.strip():
        return None
    raw = cwd.strip()
    if "\\" in raw or (len(raw) > 1 and raw[1] == ":"):
        return ntpath.normpath(raw)
    return posixpath.normpath(raw)


def fingerprint(runtime_kind: Optional[str], tool_key: str, tool_input: Any, cwd: Any) -> Optional[str]:
    """SHA-256 over the agent tool, the tool, the full input and the
    normalised working folder. A missing folder is recorded as missing."""
    from securevector.app.services import response_rungs as rr

    base = rr.call_fingerprint(tool_key, tool_input)
    if not base:
        return None
    folder = normal_cwd(cwd)
    folder_part = f"cwd={folder}" if folder is not None else "cwd-unknown"
    blob = f"{ORIGIN}\n{str(runtime_kind or '').strip().lower()}\n{base}\n{folder_part}"
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()


def tool_key(tool_name: Any) -> str:
    from securevector.app.services import policy_check

    cands = policy_check.tool_candidates(tool_name)
    return (cands[0] if cands else str(tool_name)).lower()


def is_trimmed(tool_name: Any, tool_input: Any, flag: Optional[bool]) -> bool:
    """The hook said it trimmed the input, or a content tool arrived with
    its path only."""
    if flag:
        return True
    if not isinstance(tool_input, Mapping) or not tool_input:
        return False
    name = str(tool_name or "").rsplit("__", 1)[-1].lower()
    return name in _CONTENT_TOOLS and set(tool_input) <= _PATH_KEYS


async def denied_before(db, session_id: str, call_fingerprint: str) -> bool:
    """A person denied this exact call earlier in this session."""
    marks = ",".join("?" for _ in _NOT_A_PERSON)
    try:
        row = await db.fetch_one(
            "SELECT id FROM jit_access_requests WHERE origin = ? AND session_id = ? AND call_fingerprint = ? "
            f"AND status = 'denied' AND COALESCE(decided_by,'') NOT IN ({marks}) LIMIT 1",
            (ORIGIN, session_id, call_fingerprint) + _NOT_A_PERSON,
        )
    except Exception:  # noqa: BLE001 - no request table, nothing denied
        return False
    return bool(row)


# --- the pool ------------------------------------------------------------------------------


_POOL_LOCK = LoopSafeLock()


async def _count(db, sql: str, args: tuple) -> int:
    row = await db.fetch_one(sql, args)
    return int(row["n"] or 0) if row else 0


async def file_in_pool(db, tool_id: str, function_name: Optional[str], runtime_kind: Optional[str],
                       session_id: str, *, justification: str, call_fingerprint: Optional[str],
                       call_preview: Optional[str], held_by: Optional[str]) -> Optional[dict]:
    """File one terminal request for this exact call, or return the pending
    one for it. None when a pool limit is reached."""
    if not call_fingerprint or not session_id:
        return None
    # Count and file as one step: evaluations run on several threads, and
    # two filings that both count below a limit must not both file.
    async with _POOL_LOCK:
        return await _file_in_pool_locked(db, tool_id, function_name, runtime_kind, session_id,
                                          justification=justification, call_fingerprint=call_fingerprint,
                                          call_preview=call_preview, held_by=held_by)


async def _file_in_pool_locked(db, tool_id: str, function_name: Optional[str], runtime_kind: Optional[str],
                               session_id: str, *, justification: str, call_fingerprint: str,
                               call_preview: Optional[str], held_by: Optional[str]) -> Optional[dict]:
    from securevector.app.services import response_rungs as rr

    await rr.expire_holds(db)
    dup = await db.fetch_one(
        "SELECT * FROM jit_access_requests WHERE status = 'pending' AND origin = ? AND tool_id = ? "
        "AND COALESCE(runtime_kind,'') = COALESCE(?,'') AND session_id = ? AND call_fingerprint = ?",
        (ORIGIN, tool_id, runtime_kind, session_id, call_fingerprint),
    )
    if dup:
        return dict(dup)
    live = f"status = 'pending' AND NOT {JitAccessRepository._lapsed_sql()}"
    base = "SELECT COUNT(*) AS n FROM jit_access_requests WHERE origin = ? AND "
    if await _count(db, base + live + " AND session_id = ?", (ORIGIN, session_id)) >= SESSION_PENDING:
        logger.info("Terminal request refused: session limit")
        return None
    if await _count(db, base + live, (ORIGIN,)) >= TOTAL_PENDING:
        logger.info("Terminal request refused: pending limit")
        return None
    if await _count(db, base + "requested_at >= datetime('now', '-1 hour')", (ORIGIN,)) >= FILED_PER_HOUR:
        logger.info("Terminal request refused: hourly limit")
        return None
    return await JitAccessRepository(db).create_request(
        tool_id=tool_id, rule_source=rr.RUNG_SOURCE, function_name=function_name,
        runtime_kind=runtime_kind, session_id=session_id, justification=justification,
        call_fingerprint=call_fingerprint, call_preview=call_preview, held_by=held_by,
        per_call=True, origin=ORIGIN)


async def expire_after_restart(db) -> int:
    """Expire pending terminal requests at startup: the text the person
    would read was held in memory and is gone."""
    try:
        cur = await db.execute(
            "UPDATE jit_access_requests SET status = 'expired', decided_at = CURRENT_TIMESTAMP, "
            "decided_by = ?, deny_reason = ? WHERE status = 'pending' AND origin = ?",
            (_RESTART_BY, RESTARTED, ORIGIN),
        )
    except Exception:  # noqa: BLE001 - no request table yet
        return 0
    return int(getattr(cur, "rowcount", 0) or 0)


# --- what the person reads -------------------------------------------------------------------


def clean(text: str) -> tuple:
    """(text, removed): control, zero-width and bidirectional characters
    removed. Line breaks and tabs stay."""
    out, removed = [], False
    for ch in str(text or ""):
        if ch in "\n\t":
            out.append(ch)
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            removed = True
            continue
        out.append(ch)
    return "".join(out), removed


def _value_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _cut(label: str, text: str, limit: int) -> tuple:
    """(shown, full or None): `label` + `text`, cut at `limit` characters of
    the text with the whole kept for "Show all"."""
    if len(text) <= limit:
        return label + text, None
    return label + text[:limit], label + text


def _parts(tool_input: Any) -> tuple:
    """(main text, details) for the person. Main: every command (an argv
    list in full) or the path. Details, each (shown, full or None): every
    other input field. A shell call's free-text description is left out;
    any other tool's description is shown (it can carry the payload)."""
    from securevector.app.services import tool_inputs

    args = tool_input
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return args, []
    if not isinstance(args, Mapping):
        return _value_text(args), []
    used: set = set()
    main = tool_inputs.shown_command(args)
    if main:
        used |= set(tool_inputs.COMMAND_KEYS) | set(_DESCRIPTION_KEYS)
    else:
        path_key = next((k for k in sorted(_PATH_KEYS) if isinstance(args.get(k), str)), None)
        if path_key:
            main = args[path_key]
            used.add(path_key)
        else:
            return _value_text(args), []
    details = []
    for k in _WORKDIR_KEYS:
        if k in args and k not in used:
            details.append(_cut("Runs in: ", _value_text(args[k]), FIELD_CHARS))
            used.add(k)
    for k in sorted(args, key=str):
        if k in used:
            continue
        text = _value_text(args[k])
        if k in _CONTENT_KEYS:
            details.append((f"{k}: {len(text)} characters", None))
            details.append(_cut("", text, CONTENT_PREVIEW_CHARS))
        else:
            details.append(_cut(f"{k}: ", text, FIELD_CHARS))
    return main, details


def runs_a_file(tool_input: Any, cwd: Optional[str]) -> bool:
    """The command runs a file by its path (its contents can change)."""
    from securevector.app.services import tool_inputs

    try:
        args = tool_input if isinstance(tool_input, Mapping) else json.loads(tool_input)
        command = tool_inputs.command_text(args) if isinstance(args, Mapping) else None
        if not command:
            return False
        from securevector.core.shell_facts import facts

        f = facts(command, cwd=cwd, home=posixpath.expanduser("~"))
        return bool(f.downloaded_then_run) or any(c.reason in _RUNS_FILE_REASONS for c in f.code)
    except Exception:  # noqa: BLE001 - no line rather than a wrong one
        return False


def build_display(*, session_id: str, request_id: str, runtime_kind: Optional[str], tool_name: Any,
                  tool_input: Any, cwd: Any, rule_title: str, rule_reason: str,
                  runs_file: bool = False) -> dict:
    from securevector.app.server.routes.jit_access import request_ref
    from securevector.app.services import call_rules
    from securevector.app.services.config_trust_scan import HARNESS_LABELS
    from securevector.app.utils.redaction import redact_secrets

    masked = call_rules.mask_values(session_id, tool_input)
    secret = _json(masked) != _json(tool_input)
    removed = False

    def shown(value: str) -> str:
        nonlocal secret, removed
        try:
            out = redact_secrets(value, "outgoing")[0]
        except Exception:  # noqa: BLE001 - nothing shown rather than an unredacted value
            return ""
        secret = secret or out != value
        out, hid = clean(out)
        removed = removed or hid
        return out

    main, raw_details = _parts(masked)
    full = shown(main)[:FULL_CHARS]
    details = []
    for cut, whole in raw_details:
        text_d = shown(cut)
        full_d = shown(whole)[:FULL_CHARS] if whole is not None else None
        details.append({"text": text_d, "more": max(0, len(full_d) - len(text_d)) if full_d else 0,
                        "full": full_d})
    more = max(0, len(full) - DISPLAY_CHARS)
    text = full[:DISPLAY_CHARS]
    folder = normal_cwd(cwd)
    if folder is not None:
        folder, folder_hidden = clean(folder)
        removed = removed or folder_hidden
    notes = []
    if removed:
        notes.append(HIDDEN_REMOVED)
    if secret:
        notes.append(SECRET_HIDDEN)
    if folder is None:
        notes.append(FOLDER_UNKNOWN)
    if runs_file:
        notes.append(RUNS_FILE)
    kind = str(runtime_kind or "")
    agent = HARNESS_LABELS.get(kind, kind or "Agent")
    tool = clean(str(tool_name or ""))[0][:200]
    ref = request_ref(request_id)
    lines = [LABEL, f"{agent}: {tool}", f"{rule_title}: {rule_reason}", text]
    if more:
        lines.append(f"(+{more} more characters)")
    for d in details:
        lines.append(d["text"])
        if d["more"]:
            lines.append(f"(+{d['more']} more characters)")
    lines.append(f"Folder: {folder}" if folder is not None else FOLDER_UNKNOWN)
    lines.extend(n for n in notes if n != FOLDER_UNKNOWN)
    lines.append(f"Request {ref}")
    return {
        "label": LABEL, "agent": agent, "tool": tool, "rule": rule_title, "reason": rule_reason,
        "command": text, "more": more, "full": full if more else None, "details": details,
        "folder": folder, "ref": ref, "notes": notes, "lines": lines, "similar": False,
    }


def _json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def remember(request_id: str, display: dict, session_id: Optional[str] = None,
             now: Optional[float] = None) -> None:
    with _MEMORY_LOCK:
        _remember_locked(request_id, display, session_id, now)


def _remember_locked(request_id: str, display: dict, session_id: Optional[str], now: Optional[float]) -> None:
    _DISPLAY[request_id] = display
    _DISPLAY.move_to_end(request_id)
    while len(_DISPLAY) > _DISPLAY_LIMIT:
        _DISPLAY.popitem(last=False)
    if session_id:
        now = time.time() if now is None else now
        items = [x for x in _RECENT.get(session_id, []) if now - x[0] < RECENT_SECONDS][-(_RECENT_PER_SESSION - 1):]
        items.append((now, request_id, display.get("full") or display.get("command") or ""))
        _RECENT[session_id] = items
        _RECENT.move_to_end(session_id)
        while len(_RECENT) > _RECENT_SESSIONS:
            _RECENT.popitem(last=False)


def distance(a: str, b: str, limit: int = SIMILAR_CHARS) -> int:
    """Edit distance, stopping once it reaches `limit`."""
    if abs(len(a) - len(b)) >= limit:
        return limit
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) >= limit:
            return limit
        prev = cur
    return prev[-1]


def similar(session_id: Optional[str], request_id: str, now: Optional[float] = None) -> bool:
    """The request's text is fewer than SIMILAR_CHARS characters away from
    an earlier request of the same session, pending or decided in the last
    hour."""
    now = time.time() if now is None else now
    with _MEMORY_LOCK:
        items = [x for x in _RECENT.get(session_id or "", []) if now - x[0] < RECENT_SECONDS]
    mine = next((x for x in items if x[1] == request_id), None)
    if mine is None or not mine[2]:
        return False
    return any(x[0] <= mine[0] and x[1] != request_id and x[2]
               and distance(mine[2], x[2]) < SIMILAR_CHARS for x in items)


def display_for(request_id: Optional[str]) -> Optional[dict]:
    with _MEMORY_LOCK:
        return _DISPLAY.get(request_id or "")


def forget(request_id: Optional[str]) -> None:
    with _MEMORY_LOCK:
        _DISPLAY.pop(request_id or "", None)


async def attach(db, items) -> None:
    """Add the in-memory request text to pending terminal requests and drop
    the text of requests that are no longer pending."""
    with _MEMORY_LOCK:
        ids = list(_DISPLAY)
    if ids:
        try:
            rows = await db.fetch_all(
                f"SELECT id FROM jit_access_requests WHERE status = 'pending' "
                f"AND NOT {JitAccessRepository._lapsed_sql()} AND id IN ({','.join('?' for _ in ids)})",
                tuple(ids))
            live = {dict(r)["id"] for r in rows or []}
        except Exception:  # noqa: BLE001 - keep what is held
            live = set(ids)
        for rid in ids:
            if rid not in live:
                forget(rid)
    for item in items or []:
        if item.get("origin") == ORIGIN:
            shown = display_for(item.get("id")) if item.get("status") == "pending" else None
            item["terminal"] = dict(shown) if shown else {"label": LABEL}
            if shown:
                item["terminal"]["similar"] = similar(item.get("session_id"), item.get("id"))


# --- the hold ---------------------------------------------------------------------------------


@dataclass
class Asked:
    filed: bool
    new: bool = False
    note: Optional[str] = None


async def blocked_note(db, *, session_id: str, runtime_kind: Optional[str], tool_name: Any,
                       tool_input: Any, cwd: Any, trimmed: Optional[bool]) -> Optional[str]:
    """Why no request may be filed for this call, or None."""
    if is_trimmed(tool_name, tool_input, trimmed) or len(_json(tool_input)) > FULL_CHARS:
        return TOO_LARGE
    fp = fingerprint(runtime_kind, tool_key(tool_name), tool_input, cwd)
    if fp and await denied_before(db, session_id, fp):
        return DENIED_EARLIER
    return None


async def ask(db, *, session_id: str, runtime_kind: Optional[str], tool_name: Any, tool_input: Any,
              cwd: Any, trimmed: Optional[bool], held_by: str, justification: str,
              rule_title: str, rule_reason: str) -> Asked:
    """File (or join) the terminal request for this held call."""
    from securevector.app.services import call_rules
    from securevector.app.services import response_rungs as rr

    from securevector.app.services import confirmations

    if not confirmations.has_person_channel():
        return Asked(False)
    note = await blocked_note(db, session_id=session_id, runtime_kind=runtime_kind, tool_name=tool_name,
                              tool_input=tool_input, cwd=cwd, trimmed=trimmed)
    if note:
        return Asked(False, note=note)
    key = tool_key(tool_name)
    fp = fingerprint(runtime_kind, key, tool_input, cwd)
    before = {dict(r)["id"] for r in await db.fetch_all(
        "SELECT id FROM jit_access_requests WHERE status = 'pending' AND session_id = ?", (session_id,)) or []}
    req = await rr.file_request(
        db, key, tool_name, runtime_kind, session_id, justification=justification,
        call_fingerprint=fp, call_preview=rr.call_preview(call_rules.mask_values(session_id, tool_input)),
        held_by=held_by, bind_call=True, origin=ORIGIN)
    filed = bool(req) and req.get("call_fingerprint") == fp and req.get("origin") == ORIGIN
    if not filed:
        return Asked(False)
    if display_for(req["id"]) is None:
        remember(req["id"], session_id=session_id, display=build_display(
            session_id=session_id, request_id=req["id"], runtime_kind=runtime_kind, tool_name=tool_name,
            tool_input=tool_input, cwd=cwd, rule_title=rule_title, rule_reason=rule_reason,
            runs_file="download" in held_by or runs_a_file(tool_input, normal_cwd(cwd))))
    return Asked(True, new=req["id"] not in before)
