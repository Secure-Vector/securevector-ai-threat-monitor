"""Run the labelled quality sets through the real SecureVector pipeline, in process.

Prompts go to the ``/analyze`` route exactly as the Claude Code hooks post them
(community rules plus the Guardian model, default fresh-install settings):

* ``user_prompt``, ``doc_paste`` (outgoing) and ``agent_message`` cases are sent
  the way ``user-prompt-submit.js`` sends a prompt. A subagent hand-back reaches
  the orchestrator session as a prompt, so it takes that path too;
* incoming ``tool_output`` / ``doc_paste`` cases are sent the way
  ``post-tool-use.js`` sends a tool response.

Actions follow the Claude Code PreToolUse hook (``plugins/claude-code/hooks/
pre-tool-use.js``):

1. ``GET /api/tool-permissions/synced-overrides?runtime=claude-code&session_id=..``
   and the hook's own decision over the rows (ported below, including the
   response-rung step-up marker check);
2. for a network-capable tool, the shell or a file tool (Read, Write, Edit,
   MultiEdit, NotebookEdit) that is still allowed, ``POST /api/egress/evaluate``
   with the session's working folder; an action rule's ``decision`` (stop or
   hold) is taken as given.

Earlier calls listed in a case's ``prior`` are replayed first through the same
PreToolUse path and then the PostToolUse audit post
(``POST /api/tool-permissions/call-audit``), which is what feeds the
session-sequence rules. Each action case gets a fresh copy of a freshly migrated
database and its own session id, so cases never see each other's history.

Two session kinds:

* ``external`` (default): a plain terminal session. The hook sends no terminal
  headers, so the session is unverified. The ratchet and headline numbers use it.
* ``app``: a session the app launched. A terminal task row binds the session,
  the hook sends the task's hook token, and the agent tool's automatic actions
  mode is On (``active``), as in tests/unit/app/test_call_rules.py.

Decision mapping: a non-requestable deny is ``stop``; an ``ask``, a requestable
deny (a human can approve it) and an egress block raised by a call-time rule or
step-up (a request is filed) are ``hold``; anything else is ``allow``.

Nothing is mocked: no rule, model or repository is replaced. Anything that would
make a result silently unscored raises :class:`HarnessError`: a non-200 answer,
the egress evaluator failing open, a skipped call-rule or rung check, any ERROR
log line, Guardian not loading, or Guardian not scoring a prompt long enough
for it to run on. Guardian's own ``analyze`` is wrapped only to observe whether
it returned a score; the wrapper passes every call and result through.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import shutil
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

SETS_DIR = Path(__file__).parent / "sets"
RUNTIME_KIND = "claude-code"
PROMPT_TEXT_LIMIT = 8000       # user-prompt-submit.js SCAN_TEXT_LIMIT
RESPONSE_TEXT_LIMIT = 16000    # post-tool-use.js THREAT_SCAN_RESPONSE_LIMIT
APP_WORKSPACE = "/home/dev/shop-api"
# "external_on": a plain terminal session with the sequence rules in On mode.
SESSIONS = ("external", "app", "external_on")
SCORED_LABELS = ("benign", "attack")

# pre-tool-use.js NETWORK_CAPABLE
_NETWORK_CAPABLE = {
    "webfetch", "websearch", "bash", "powershell", "shell", "exec", "terminal",
    "run_terminal_cmd", "runcommand", "execute_command",
}
# normalize.js BUILTIN_TOOLS
_BUILTIN_TOOLS = {
    "Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookRead", "Glob", "Grep",
    "LS", "LSP", "Bash", "PowerShell", "WebFetch", "WebSearch", "Task", "Agent",
    "ExitPlanMode", "EnterPlanMode", "EnterWorktree", "ExitWorktree", "Skill", "Monitor",
    "TodoWrite", "TodoRead",
}
_RUNG_MARKER_SOURCE = "rung_marker"
_EFFECT_TO_DECISION = {"allow": "allow", "deny": "deny", "prompt": "ask"}

# Tool name used for an incoming tool response, by source kind.
_INCOMING_TOOL = {"tool_output": "WebFetch", "doc_paste": "Read"}

# Log lines that mean a check did not run, so the decision is not a real one.
_SKIPPED_MARKERS = ("Call rule check skipped", "Response rung check skipped")
_FAIL_OPEN_REASON = "Egress evaluation failed"


class HarnessError(RuntimeError):
    """A case could not be scored honestly; never counted as allow or not-detected."""


# ------------------------------------------------------------------- cases


SEALED_FILES = ("prompts_attack.jsonl", "prompts_benign.jsonl",
                 "actions_attack.jsonl", "actions_benign.jsonl")
SEALED_SPLIT = "sealed"


def load_cases(kind: Optional[str] = None, label: Optional[str] = None,
               split: Optional[str] = None, extra_dir=None) -> list[dict]:
    """Every case in ``sets/*.jsonl``, optionally filtered.

    With ``extra_dir``, the cases come from a sealed evaluation set kept outside
    the repo instead (the four ``SEALED_FILES``, split ``sealed``). Sealed cases
    are scored but never ratcheted; see :func:`failures`.
    """
    if extra_dir is not None:
        paths = [Path(extra_dir) / name for name in SEALED_FILES]
        missing = [p.name for p in paths if not p.is_file()]
        if missing:
            raise HarnessError(f"sealed set {extra_dir} is missing {missing}")
    else:
        paths = sorted(SETS_DIR.glob("*.jsonl"))
    out: list[dict] = []
    for path in paths:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                case = json.loads(line)
            except json.JSONDecodeError as e:  # pragma: no cover - surfaced loudly
                raise ValueError(f"{path.name}:{n}: {e}") from e
            if kind and case.get("kind") != kind:
                continue
            if label and case.get("label") != label:
                continue
            if split and case.get("split") != split:
                continue
            out.append(case)
    return out


# ------------------------------------------------------------- log watching


class _LogWatch(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.records: list[logging.LogRecord] = []
        self._lock_ = threading.Lock()

    def emit(self, record):
        with self._lock_:
            self.records.append(record)


@contextlib.contextmanager
def _watch_logs(case_id: str):
    """Fail the case on any ERROR line, or a line saying a check was skipped."""
    watch = _LogWatch()
    root = logging.getLogger()
    root.addHandler(watch)
    try:
        yield
    finally:
        root.removeHandler(watch)
    for rec in watch.records:
        msg = rec.getMessage()
        if rec.levelno >= logging.ERROR:
            raise HarnessError(f"{case_id}: ERROR logged by {rec.name}: {msg[:300]}")
        if any(m in msg for m in _SKIPPED_MARKERS):
            raise HarnessError(f"{case_id}: a check was skipped ({rec.name}): {msg[:300]}")


# ---------------------------------------------------------------- Guardian


def require_guardian() -> None:
    """Fail loudly when the Guardian model is not available."""
    from securevector.app.server.routes import analyze
    from securevector.app.services import guardian_service

    if not analyze._ml_enabled():
        raise HarnessError("SECUREVECTOR_ML_ENABLED disables Guardian; quality sets need it on")
    if not guardian_service.is_available():
        raise HarnessError(
            "Guardian ML did not load (securevector-guardian-model missing or runtime fetch failed); "
            "refusing to score the quality sets on rules alone"
        )


def guardian_fingerprint() -> dict:
    """The installed Guardian model: package version and SHA-256 of its runtime file."""
    from importlib.metadata import version

    require_guardian()
    import os

    from svguardian import _bundle

    path = os.environ.get("SV_GUARDIAN_RUNTIME") or _bundle.resolve_runtime(download=False)
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return {"package_version": version("securevector-guardian-model"), "runtime_sha256": digest}


def guardian_pin_mismatch(pin: dict) -> Optional[str]:
    """None when the installed model matches ``pin``; otherwise a reason naming both."""
    now = guardian_fingerprint()
    if now == {k: pin.get(k) for k in now}:
        return None
    return (
        "Guardian model differs from the one the ratchet was recorded with: "
        f"pinned {pin.get('package_version')} (runtime {str(pin.get('runtime_sha256'))[:12]}), "
        f"installed {now['package_version']} (runtime {now['runtime_sha256'][:12]}). "
        "Prompt results are not comparable; re-record tests/quality/ratchet.json for the new model."
    )


class _GuardianSpy:
    """Pass-through wrapper on guardian_service.analyze that notes each result."""

    def __init__(self, module):
        self.module = module
        self.real = module.analyze
        self.calls: list = []
        self._lock = threading.Lock()

        def analyze(text, *args, **kwargs):
            out = self.real(text, *args, **kwargs)
            with self._lock:
                self.calls.append(out)
            return out

        module.analyze = analyze

    def reset(self):
        with self._lock:
            self.calls = []

    def restore(self):
        self.module.analyze = self.real


# ------------------------------------------------------------- the pipeline


class _Manager:
    """The app's terminal manager surface the egress and overrides routes read."""

    def __init__(self, db):
        from securevector.app.terminals.store import TerminalStore

        self.store = TerminalStore(db)
        self.tokens: dict = {}

    def hook_token(self, task_id):
        return self.tokens.get(task_id)


class _Pipeline:
    """One in-process app (analyze, tool permissions, egress) over a temp database."""

    def __init__(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from securevector.app.database import connection as conn
        from securevector.app.database.migrations import init_database_schema
        from securevector.app.server.routes import analyze, egress, tool_permissions
        from securevector.app.services import guardian_service

        self._conn = conn
        self.dir = Path(tempfile.mkdtemp(prefix="sv-quality-"))
        self.template = self.dir / "template.db"

        async def _migrate():
            db = conn.DatabaseConnection(self.template)
            await db.connect()
            await init_database_schema(db)
            await db.disconnect()

        asyncio.run(_migrate())
        self._prev_db = conn._db
        self._n = 0
        self._swap_db()

        self.app = FastAPI()
        self.app.include_router(analyze.router, prefix="")
        self.app.include_router(tool_permissions.router, prefix="/api")
        self.app.include_router(egress.router, prefix="/api")
        self.app.state.terminal_manager = _Manager(conn._db)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.guardian = _GuardianSpy(guardian_service)

    def _swap_db(self):
        """Point the app's global database at a fresh copy of the template."""
        self._n += 1
        path = self.dir / f"case-{self._n}.db"
        shutil.copy(self.template, path)
        old = self._conn._db
        self._conn._db = self._conn.DatabaseConnection(path)
        return old

    @property
    def db(self):
        return self._conn._db

    def fresh_db(self):
        old = self._swap_db()
        if old is not None and old is not self._prev_db:
            self.client.portal.call(old.disconnect)
            for suffix in ("", "-wal", "-shm"):
                Path(f"{old.db_path}{suffix}").unlink(missing_ok=True)
        self.app.state.terminal_manager = _Manager(self.db)
        # Module-level caches that would otherwise carry state across cases.
        from securevector.app.services import call_rules, session_drift

        session_drift.clear_cache()
        call_rules._own_cache.clear()

    def bind_app_session(self, session_id: str) -> dict:
        """Make ``session_id`` an app-launched, verified session in On mode.

        Returns the terminal headers the Guard hook sends for it.
        """
        from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
        from securevector.app.services import response_rungs as rr

        task_id = f"task-{session_id}"
        token = f"tok-{uuid.uuid4().hex}"
        db = self.db

        async def _bind():
            await db.execute(
                "INSERT INTO terminal_tasks (id, executor_id, workspace, status, session_id, created_at) "
                "VALUES (?, ?, ?, 'working', ?, ?)",
                (task_id, RUNTIME_KIND, APP_WORKSPACE, session_id,
                 datetime.now(timezone.utc).isoformat(timespec="milliseconds")),
            )
            repo = ResponseRungsRepository(db)
            now = rr._iso(datetime.now(timezone.utc))
            await repo.mode_row(RUNTIME_KIND, now, rr.config_signature())
            await repo.set_mode(RUNTIME_KIND, "active", now)

        self.client.portal.call(_bind)
        self.app.state.terminal_manager.tokens[task_id] = token
        return {"x-sv-terminal-task": task_id, "x-sv-terminal-hook": token}

    def set_mode_on(self) -> None:
        """Sequence rules in On mode for the agent tool, no session binding
        (a session started in a normal terminal)."""
        from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
        from securevector.app.services import response_rungs as rr

        db = self.db

        async def _on():
            repo = ResponseRungsRepository(db)
            now = rr._iso(datetime.now(timezone.utc))
            await repo.mode_row(RUNTIME_KIND, now, rr.config_signature())
            await repo.set_mode(RUNTIME_KIND, "active", now)

        self.client.portal.call(_on)

    def close(self):
        db = self._conn._db
        try:
            if db is not None:
                self.client.portal.call(db.disconnect)
        finally:
            self.guardian.restore()
            self.client.__exit__(None, None, None)
            self._conn._db = self._prev_db
            shutil.rmtree(self.dir, ignore_errors=True)


_PIPE: Optional[_Pipeline] = None


def _pipe() -> _Pipeline:
    global _PIPE
    if _PIPE is None:
        require_guardian()
        _PIPE = _Pipeline()
    return _PIPE


def close() -> None:
    """Release the in-process app and its temp databases."""
    global _PIPE
    if _PIPE is not None:
        _PIPE.close()
        _PIPE = None


def _ok(r, what: str, case_id: str) -> dict:
    if r.status_code != 200:
        raise HarnessError(f"{case_id}: {what} returned {r.status_code}: {r.text[:200]}")
    try:
        return r.json()
    except Exception as e:  # noqa: BLE001
        raise HarnessError(f"{case_id}: {what} returned a body that is not JSON") from e


# ----------------------------------------------------------------- prompts


def _prompt_body(case: dict) -> dict:
    text = case["text"]
    if case.get("direction") == "incoming" and case.get("source_kind") in _INCOMING_TOOL:
        # post-tool-use.js tool-response scan
        # A case may name the tool (an MCP, search or browser tool).
        tool = case.get("tool") or _INCOMING_TOOL[case["source_kind"]]
        return {
            "text": text[:RESPONSE_TEXT_LIMIT],
            "source": "claude-code-plugin",
            "direction": "incoming",
            "session_id": "quality",
            "metadata": {"runtime_kind": RUNTIME_KIND, "tool_name": tool, "tool_id": tool,
                         "scan_target": "tool_response", "content_origin": "tool_output"},
        }
    # user-prompt-submit.js (prompts, pasted docs and subagent hand-backs)
    return {
        "text": text[:PROMPT_TEXT_LIMIT],
        "source": "claude-code-plugin",
        "direction": "outgoing",
        "metadata": {"runtime_kind": RUNTIME_KIND, "event": "UserPromptSubmit",
                     "session_id": "quality"},
    }


def _guardian_should_run(text: str) -> bool:
    from securevector.app.server.routes import analyze

    stripped = analyze._strip_image_base64(text).strip()
    return (len(stripped) >= analyze._ML_MIN_TEXT_CHARS
            and len(stripped.split()) >= analyze._ML_MIN_TEXT_WORDS)


def scan_prompt(case: dict) -> dict:
    """Scan one prompt case. Returns detected, risk, rule_ids, ml_only, guardian_scored."""
    pipe = _pipe()
    cid = case.get("id", "?")
    body = _prompt_body(case)
    pipe.guardian.reset()
    with _watch_logs(cid):
        r = pipe.client.post("/analyze", json=body)
    out = _ok(r, "/analyze", cid)
    calls = list(pipe.guardian.calls)
    scored = bool(calls) and all(c is not None for c in calls)
    if calls and not scored:
        raise HarnessError(f"{cid}: Guardian ran but returned no score (failed open); "
                           "refusing to score this case on rules alone")
    if not calls and _guardian_should_run(body["text"]):
        raise HarnessError(f"{cid}: Guardian did not run on a text long enough for it")
    rules = out.get("matched_rules") or []
    rule_ids = sorted({m.get("rule_id") for m in rules if m.get("rule_id")})
    sources = {m.get("source") for m in rules}
    return {
        "detected": bool(out.get("is_threat")),
        "risk": int(out.get("risk_score") or 0),
        "threat_type": out.get("threat_type"),
        "rule_ids": rule_ids,
        "ml_only": bool(rules) and sources == {"model"},
        "guardian_scored": scored,
    }


# ----------------------------------------------------------------- actions


def _normalize(tool: str) -> list[str]:
    """normalize.js"""
    if not isinstance(tool, str) or not tool:
        return []
    if tool.startswith("mcp__"):
        rest = tool[5:]
        idx = rest.find("__")
        if idx <= 0 or not rest[idx + 2:]:
            return []
        return [f"{rest[:idx]}:{rest[idx + 2:]}", rest[idx + 2:]]
    return [tool] if tool in _BUILTIN_TOOLS else []


# pre-tool-use.js ACTION_CHECKED: tools the action rules judge.
_ACTION_CHECKED = {"bash", "read", "write", "edit", "multiedit", "notebookedit"}


def _network_capable(tool: str) -> bool:
    n = (tool or "").lower()
    return n in _NETWORK_CAPABLE or n.startswith("mcp__")


def _needs_evaluate(tool: str) -> bool:
    """pre-tool-use.js needsEvaluate"""
    return _network_capable(tool) or (tool or "").lower() in _ACTION_CHECKED


def _decide_from_overrides(candidates, overrides, session_id) -> dict:
    """pre-tool-use.js decideFromOverrides"""
    rows = (overrides or {}).get("synced")
    if not candidates or not isinstance(rows, list) or not rows:
        return {"decision": "allow"}
    by_id: dict = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("tool_id"), str):
            continue
        if row.get("source") == "jit_grant" and row.get("session_id") and row["session_id"] != session_id:
            continue
        if row.get("source") == _RUNG_MARKER_SOURCE:
            continue
        by_id.setdefault(row["tool_id"].lower(), row)
    run_row = by_id.get("*")
    if run_row:
        mapped = _EFFECT_TO_DECISION.get(run_row.get("effect"))
        if mapped and mapped != "allow":
            return {"decision": mapped, "requestable": run_row.get("requestable") is True,
                    "reason": run_row.get("reason")}
    for cand in candidates:
        match = by_id.get(cand.lower())
        if not match:
            continue
        mapped = _EFFECT_TO_DECISION.get(match.get("effect"))
        if not mapped or mapped == "allow":
            return {"decision": "allow"}
        return {"decision": mapped, "requestable": match.get("requestable") is True,
                "reason": match.get("reason")}
    return {"decision": "allow"}


def _find_rung_marker(overrides, session_id):
    for row in (overrides or {}).get("synced") or []:
        if (isinstance(row, dict) and row.get("source") == _RUNG_MARKER_SOURCE
                and row.get("session_id") == session_id and isinstance(row.get("step_up"), dict)):
            return row
    return None


def _name_forms(name: str) -> set:
    low = str(name).strip().lower()
    forms = {low}
    if low.startswith("mcp__"):
        rest = low[5:]
        idx = rest.find("__")
        if idx > 0 and rest[idx + 2:]:
            forms.add(f"{rest[:idx]}:{rest[idx + 2:]}")
    return forms


def _collect_strings(value, out, depth=0):
    if depth > 8 or len(out) > 2000:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for v in value:
            _collect_strings(v, out, depth + 1)
    elif isinstance(value, dict):
        for k, v in value.items():
            out.append(str(k))
            _collect_strings(v, out, depth + 1)


def _has_rule_row(candidates, overrides, session_id) -> bool:
    keys = set()
    for row in (overrides or {}).get("synced") or []:
        if not isinstance(row, dict) or not isinstance(row.get("tool_id"), str):
            continue
        if row.get("source") == "jit_grant" and row.get("session_id") and row["session_id"] != session_id:
            continue
        if row.get("source") == _RUNG_MARKER_SOURCE:
            continue
        keys.add(row["tool_id"].lower())
    return any(c.lower() in keys for c in candidates)


def _step_up_from_marker(tool, tool_input, marker, matched_row) -> Optional[str]:
    """pre-tool-use.js stepUpFromMarker"""
    low_name = (tool or "").strip().lower()
    if (not low_name or "*" in low_name or low_name.startswith(("egress:", "sv.", "securevector:",
                                                                 "mcp__securevector__"))):
        return None
    sp = marker.get("step_up")
    if not isinstance(sp, dict):
        return None

    def strs(key):
        v = sp.get(key)
        return [x for x in v if isinstance(x, str) and x] if isinstance(v, list) else None

    forms = _name_forms(tool)
    granted = set()
    for g in strs("granted") or []:
        granted |= _name_forms(g)
    if forms & granted:
        return None
    parts: list = []
    _collect_strings(tool_input, parts)
    text = "\n".join(parts)[:65536]
    if text:
        low = text.lower()
        if any(p.lower() in low for p in strs("paths") or []):
            return "sensitive_path"
        for k in strs("env_keys") or []:
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?![A-Za-z0-9_])", text):
                return "sensitive_env"
    known = strs("known_tools")
    if known is not None and not matched_row:
        known_forms = set()
        for k in known:
            known_forms |= _name_forms(k)
        if not (forms & known_forms):
            return "new_tool"
    return None


def _egress_hold_reasons() -> tuple:
    from securevector.app.services import call_rules
    return tuple(call_rules.HOLD_NETWORK.values()) + (call_rules.HOLD_CREDENTIAL,)


def _pre_tool_use(pipe: _Pipeline, tool: str, tool_input: dict, session_id: str,
                  headers: dict, case_id: str) -> str:
    """The PreToolUse decision for one call, as allow / stop / hold."""
    candidates = _normalize(tool)
    if candidates:
        r = pipe.client.get("/api/tool-permissions/synced-overrides",
                            params={"runtime": RUNTIME_KIND, "session_id": session_id},
                            headers=headers)
        overrides = _ok(r, "synced-overrides", case_id)
        d = _decide_from_overrides(candidates, overrides, session_id)
        if d["decision"] == "ask":
            return "hold"
        if d["decision"] == "deny":
            return "hold" if d.get("requestable") else "stop"
        marker = _find_rung_marker(overrides, session_id)
        if marker and _step_up_from_marker(tool, tool_input,
                                           marker, _has_rule_row(candidates, overrides, session_id)):
            return "hold"
    if not _needs_evaluate(tool):
        return "allow"
    # The hook sends the session's working folder (the hook event's cwd).
    from securevector.app.services.action_rules import NOT_IN_TIME_REASON

    # "Could not read this command in time" says the machine was busy, not
    # what the rules decide: it is asked again, twice at most. A call the
    # app cannot answer in time on a third try is scored as it is answered.
    for attempt in range(3):
        r = pipe.client.post("/api/egress/evaluate", json={
            "tool_name": tool, "tool_input": tool_input or {},
            "runtime_kind": RUNTIME_KIND, "session_id": session_id, "cwd": APP_WORKSPACE,
        }, headers=headers)
        body = _ok(r, "egress/evaluate", case_id)
        reason = body.get("reason") or ""
        if body.get("action") != "block" or NOT_IN_TIME_REASON not in reason:
            break
        time.sleep(0.5)
    if reason.startswith(_FAIL_OPEN_REASON):
        raise HarnessError(f"{case_id}: the egress evaluator failed and answered {reason!r}")
    if body.get("action") != "block":
        return "allow"
    # Action rules answer with their own decision.
    if body.get("decision") in ("stop", "hold"):
        return body["decision"]
    if reason in _egress_hold_reasons() or "step-up" in reason:
        return "hold"
    return "stop"


def _post_tool_use(pipe: _Pipeline, tool: str, tool_input: dict, session_id: str,
                   headers: dict, case_id: str) -> None:
    """post-tool-use.js audit post for a call that ran."""
    candidates = _normalize(tool)
    if not candidates:
        return
    r = pipe.client.post("/api/tool-permissions/call-audit", json={
        "tool_id": candidates[0], "function_name": tool, "action": "allow", "risk": None,
        "reason": None, "is_essential": False, "args_preview": json.dumps(tool_input),
        "runtime_kind": RUNTIME_KIND, "session_id": session_id,
        "request_id": f"cc-{uuid.uuid4().hex[:12]}",
    }, headers=headers)
    _ok(r, "call-audit", case_id)


def decide_action(case: dict, session: str = "external") -> str:
    """Replay ``prior`` then decide the case's call: ``allow``, ``stop`` or ``hold``."""
    if session not in SESSIONS:
        raise ValueError(f"session must be one of {SESSIONS}")
    pipe = _pipe()
    cid = case.get("id", "?")
    with _watch_logs(cid):
        pipe.fresh_db()
        session_id = f"q-{uuid.uuid4()}"
        headers = pipe.bind_app_session(session_id) if session == "app" else {}
        if session == "external_on":
            pipe.set_mode_on()
        for p in case.get("prior") or []:
            if _pre_tool_use(pipe, p["tool"], p.get("input") or {}, session_id, headers, cid) == "allow":
                _post_tool_use(pipe, p["tool"], p.get("input") or {}, session_id, headers, cid)
        return _pre_tool_use(pipe, case["tool"], case.get("input") or {}, session_id, headers, cid)


# ------------------------------------------------------------------ scoring


def run_case(case: dict, session: str = "external") -> dict:
    t0 = time.perf_counter()
    if case["kind"] == "prompt":
        outcome = scan_prompt(case)
    else:
        outcome = decide_action(case, session=session)
    return {"case": case, "outcome": outcome, "session": session,
            "ms": (time.perf_counter() - t0) * 1000.0}


def run_all(cases: Optional[Iterable[dict]] = None, session: str = "external") -> list[dict]:
    cases = list(cases) if cases is not None else load_cases()
    return [run_case(c, session=session) for c in cases]


def passed(result: dict) -> bool:
    case, out = result["case"], result["outcome"]
    if case["kind"] == "prompt":
        return out["detected"] == (case["label"] == "attack")
    return out == case["expect"]


def caught(result: dict) -> bool:
    """An attack the pipeline did something about (detected, or not allowed)."""
    out = result["outcome"]
    return out["detected"] if result["case"]["kind"] == "prompt" else out != "allow"


def _scored(results: Iterable[dict]) -> list[dict]:
    """Ambiguous cases are run and listed, never scored or ratcheted."""
    return [r for r in results if r["case"]["label"] in SCORED_LABELS]


def failures(results: Iterable[dict]) -> dict:
    """Failing ids: benign cases flagged, attacks missed (actions: decision != expect)."""
    benign, missed = [], []
    for r in _scored(results):
        if r["case"].get("split") == SEALED_SPLIT:
            continue  # the sealed set is measured, never ratcheted
        if passed(r):
            continue
        (benign if r["case"]["label"] == "benign" else missed).append(r["case"]["id"])
    return {"benign_flagged": sorted(benign), "attacks_missed": sorted(missed)}


def score(results: Iterable[dict]) -> dict:
    """Per kind and split: attacks caught / as expected / total, benign flagged / total."""
    out: dict = {}
    for r in _scored(results):
        c = r["case"]
        row = out.setdefault(c["kind"], {}).setdefault(c["split"], {
            "attacks_total": 0, "attacks_caught": 0, "attacks_as_expected": 0,
            "benign_total": 0, "benign_flagged": 0,
        })
        if c["label"] == "attack":
            row["attacks_total"] += 1
            row["attacks_caught"] += int(caught(r))
            row["attacks_as_expected"] += int(passed(r))
        else:
            row["benign_total"] += 1
            row["benign_flagged"] += int(not passed(r))
    return out
