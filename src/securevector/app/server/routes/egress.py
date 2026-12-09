"""
Agent egress governance API.

The enforcement path is `POST /api/egress/evaluate`: Guard plugins send a tool
call, this returns allow/block. Destination extraction and policy evaluation
live in Python rather than in each runtime's hook, so there is exactly one
evaluator and five thin clients instead of five divergent implementations of
shell-command parsing.

The evidence path is `POST /api/egress/proof`: run the containment self-test
and return a signed, chained verdict.
"""

import asyncio
import concurrent.futures
import contextlib
import contextvars
import functools
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace
from typing import Optional

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from securevector.app.database.connection import get_database
from securevector.app.database.repositories.egress import EgressRepository
from securevector.app.database.repositories.jit_access import JitAccessRepository
from securevector.app.services import (
    codex_web_observer,
    egress_attestation,
    egress_scope,
)
from securevector.app.services import action_rules
from securevector.app.services import policy_check
from securevector.app.services import response_rungs
from securevector.app.services import terminal_holds
from securevector.app.services.containment_drift import diff_proofs
from securevector.app.services.containment_proof import (
    preflight_manifest,
    run_containment_proof,
)
from securevector.core.egress import (
    ALLOW,
    BLOCK,
    VALID_PRESETS,
    EgressContext,
    EgressPolicy,
    evaluate_tool_call,
    load_baseline_pack,
    replay_policy,
    summarize_replay,
)

from securevector.app.services import decisions
from securevector.app.utils.loop_safe import LoopSafeLock
logger = logging.getLogger(__name__)
router = APIRouter()

# Loaded once. The pack is bundled with the app and never changes at runtime;
# re-reading YAML on every tool call would put file I/O in the enforcement path.
_BASELINE_PACK = None


def _pack():
    global _BASELINE_PACK
    if _BASELINE_PACK is None:
        _BASELINE_PACK = load_baseline_pack()
    return _BASELINE_PACK


async def _load_policy(repo: EgressRepository) -> EgressPolicy:
    row = await repo.get_active_policy()
    if not row:
        # No active policy means Baseline still applies. An install with no
        # policy row must not silently enforce nothing.
        return EgressPolicy()
    return EgressPolicy(
        preset=row["preset"],
        allowlist=row["allowlist"],
        denylist=row["denylist"],
        fail_closed=row["fail_closed"],
        ci_profile=row["ci_profile"],
        baseline_enabled=row["baseline_enabled"],
        policy_name=row["name"],
        policy_version=row["policy_version"],
        source=row["source"],
    )


# ============================================================ enforcement ===


class EvaluateRequest(BaseModel):
    """A tool call to evaluate for network egress."""

    tool_name: str
    tool_input: Optional[dict] = None
    runtime_kind: Optional[str] = None
    session_id: Optional[str] = None
    request_id: Optional[str] = Field(None, max_length=64)
    # Resolved endpoint for remote MCP tools. The caller knows its own MCP
    # config; the app does not.
    mcp_endpoint: Optional[str] = None
    # Host of the repo's `origin`, when the caller can cheaply determine it.
    origin_git_host: Optional[str] = None
    # The agent's working folder, for the action rules (paths, branch).
    cwd: Optional[str] = Field(None, max_length=4096)
    # Set by a hook that sent a large input as its path only.
    input_trimmed: Optional[bool] = None


# Size bounds read at the top of the evaluate route. Guard plugins send a
# shell command whole (Claude Code and Codex never trim it) and trim any
# other tool input past 64 KB to its path, so a larger input is not one the
# rules can read in time: it gets the unreadable-command hold at once.
ROUTE_COMMAND_MAX_CHARS = 200_000
# Reading time grows with the words of a command more than its characters:
# 66,000 short words in 200 KB take a second to read on a busy machine.
ROUTE_COMMAND_MAX_WORDS = 20_000
ROUTE_INPUT_MAX_CHARS = 256 * 1024
_ROUTE_INPUT_MAX_NODES = 20_000
_TOO_LARGE_REASON = "SecureVector could not read this call: it is too large to check in time."


def _data_heredoc(line: str) -> Optional[tuple]:
    """A data here-document for the word count: quoted or not (counting is
    about time, not about what runs)."""
    from securevector.app.services.tool_inputs import data_heredoc

    return data_heredoc(line, quoted_only=False)


def _command_words(text: str) -> int:
    """Words of a command that are read as command text: the body of a
    here-document that is only data for ``cat``/``tee`` is content, not
    words to read. One pass over the lines."""
    if "<<" not in text:
        return _word_breaks(text)
    total, lines, i = 0, text.split("\n"), 0
    while i < len(lines):
        line = lines[i]
        total += _word_breaks(line) + 1
        i += 1
        data = _data_heredoc(line)
        if data:
            delim, tabs = data
            while i < len(lines) and (lines[i].lstrip("\t") if tabs else lines[i]) != delim:
                i += 1
    return total


def _word_breaks(text: str) -> int:
    """Whitespace and separators in ``text`` (str.count runs in C)."""
    return sum(text.count(ch) for ch in (" ", "\n", "\t", ";", "|", "&"))


def _oversized(tool_input) -> Optional[str]:
    """Why ``tool_input`` is too large to read, or None. Walks the values
    once, stops at the first bound passed, and never copies or parses text:
    the cost does not grow with the size of the input."""
    if not isinstance(tool_input, dict):
        return None
    from securevector.app.services.tool_inputs import COMMAND_KEYS

    for key in COMMAND_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str):
            size = len(value)
            if size > 2 * ROUTE_COMMAND_MAX_WORDS and _word_breaks(value) > ROUTE_COMMAND_MAX_WORDS \
                    and _command_words(value) > ROUTE_COMMAND_MAX_WORDS:
                return "a command with too many words"
        elif isinstance(value, (list, tuple)):
            size = sum(len(v) + 1 if isinstance(v, str) else 1 for v in value[:_ROUTE_INPUT_MAX_NODES])
            if len(value) > _ROUTE_INPUT_MAX_NODES:
                return "a command with too many parts"
            if size > 2 * ROUTE_COMMAND_MAX_WORDS and len(value) + sum(
                    _word_breaks(v) for v in value if isinstance(v, str)) > ROUTE_COMMAND_MAX_WORDS:
                return "a command with too many words"
        else:
            continue
        if size > ROUTE_COMMAND_MAX_CHARS:
            return f"a command of {size} characters"
    total, nodes, stack = 0, 0, [tool_input]
    while stack:
        item = stack.pop()
        nodes += 1
        if nodes > _ROUTE_INPUT_MAX_NODES:
            return "a tool input with too many values"
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, dict):
            for k, v in item.items():
                total += len(k) if isinstance(k, str) else 0
                stack.append(v)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        if total > ROUTE_INPUT_MAX_CHARS:
            return f"a tool input over {ROUTE_INPUT_MAX_CHARS} characters"
    return None


# The route's whole budget. Guard plugins already installed allow a call the
# app has not answered in 400 ms, so any later answer is an allow: compute
# gets 250 ms, a commit that has started gets 100 ms more, and the worst
# answer is 350 ms. (The action decision inside compute has 200 ms.)
# Limit: on a machine so overloaded that the app cannot answer inside
# 400 ms, the plugin lets the call run; measured only at about 80 busy
# processes on the owner's machine.
_ROUTE_DEADLINE_S = 0.25
_COMMIT_CAP_S = 0.1


@router.post("/egress/evaluate")
async def evaluate_egress(request: EvaluateRequest, http_request: Request = None):
    """Decide a tool call (see `_evaluate_route`). The first hook call of a
    session also records the agent's process tree before it is answered
    (the lookup needs the hook's connection open), within the same budget."""
    from securevector.app.services import agent_callers, heavy_compute

    if not _HEAVY_WARMED["done"]:
        # The large-input processes start with the first call, not the first large one.
        _HEAVY_WARMED["done"] = True
        heavy_compute.warm()
    begun = time.monotonic()
    budget = _ROUTE_DEADLINE_S + _COMMIT_CAP_S
    lookup = asyncio.ensure_future(agent_callers.observe_first(
        http_request, request.runtime_kind, request.session_id, budget - 0.01))
    try:
        return await _evaluate_route(request, http_request)
    finally:
        if not lookup.done():
            try:
                await asyncio.wait_for(asyncio.shield(lookup), max(0.0, begun + budget - 0.005 - time.monotonic()))
            except asyncio.TimeoutError:
                pass


async def _evaluate_route(request: EvaluateRequest, http_request: Request = None):
    """Decide a tool call (see `_evaluate_egress`), then let the sequence
    rules note the answer: a held or stopped call is remembered, an allowed
    credential read leaves a pending arm.

    The event loop does no work here whose cost depends on the request: it
    checks the size bounds, hands the whole evaluation to a worker loop
    (`_EVAL_LOOPS`) and waits for it with a deadline. Plugins allow a call
    the app does not answer in 400 ms, so a late evaluation is answered with
    the unreadable-command hold; it then changes nothing (see `_Deadline`)."""
    if _app_closed(http_request):
        # The app is shutting down: answered at once, nothing started.
        return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "the app is shutting down")
    too_big = _oversized(request.tool_input)
    if too_big:
        # Nothing reads the rest of an input this size.
        return _hold_now(request, http_request, _TOO_LARGE_REASON, too_big)
    begun = time.monotonic()
    loop = asyncio.get_running_loop()
    # Calls of one session are judged one at a time, in arrival order (a
    # read noted by one call is seen by the next). Parallel calls queue for
    # their turn within their own deadline; a session uses one worker at a
    # time, so it cannot take the workers other sessions need.
    queue = _session_queue(request.session_id or "")
    if not queue.enter():
        return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON,
                         "this session has too many calls waiting")
    try:
        await asyncio.wait_for(queue.lock.acquire(), max(0.0, begun + _ROUTE_DEADLINE_S - time.monotonic()))
    except asyncio.TimeoutError:
        return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "route deadline passed")
    finally:
        queue.leave()
    token = _Deadline()
    answer: concurrent.futures.Future = concurrent.futures.Future()
    # A free worker, waited for within the deadline (several sessions at
    # once can have more calls in their turn than there are workers).
    # Sessions first seen moments ago share half of the workers, so made-up
    # session ids cannot take the workers known sessions need.
    new = _NEW_SESSIONS.is_new(request.session_id or "")
    turn_ended = threading.Event()
    turn_lock = threading.Lock()

    def end_turn() -> None:
        # Once only: at the deadline (route) or when the evaluation ends.
        with turn_lock:
            if turn_ended.is_set():
                return
            turn_ended.set()
        queue.release_from_any_thread(loop)

    def release() -> None:
        if new:
            _NEW_SESSIONS.give()
        end_turn()

    while True:
        work = None
        if _app_closed(http_request):
            break
        if not new or _NEW_SESSIONS.take():
            work = _EVAL_LOOPS.submit(_evaluate_full(request, http_request, token, answer=answer,
                                                     release=release))
            if work is None and new:
                _NEW_SESSIONS.give()
        if work is not None or time.monotonic() >= begun + _ROUTE_DEADLINE_S - _WORKER_WAIT_S:
            break
        await asyncio.sleep(_WORKER_WAIT_S)
    if work is None:
        queue.lock.release()
        return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "every evaluation slot is busy")
    waiting = asyncio.wrap_future(answer)
    token.end_by = begun + _ROUTE_DEADLINE_S + _COMMIT_CAP_S - _FINISH_MARGIN_S
    while True:
        now = time.monotonic()
        state, committed_at = token.state()
        if state == "open":
            due = begun + _ROUTE_DEADLINE_S
        elif state == "committing":
            # The cap bounds how long a commit holds the write lock: it runs
            # from its first write (lock wait included). A commit that has
            # written nothing holds nothing and runs to the route's budget.
            began = getattr(getattr(token.txdb, "gate", None), "began_at", None)
            due = begun + _ROUTE_DEADLINE_S + _COMMIT_CAP_S
            if began is not None:
                due = min(began + _COMMIT_CAP_S, due)
        else:
            due = begun + _ROUTE_DEADLINE_S + _COMMIT_CAP_S
        try:
            out = await asyncio.wait_for(asyncio.shield(waiting), max(0.0, min(due - now, _POLL_S)))
        except asyncio.TimeoutError:
            out = None
            if time.monotonic() < due:
                continue
        else:
            if out is not None or answer.done():
                break
        if state == "open" and token.expire():
            # The commit had not started and now never will: the late result
            # is discarded, and this hold is the call's one audit row.
            logger.warning("Evaluate passed its deadline")
            # It can no longer change anything, so the session's next call
            # does not wait for its leftover work (one slow call must not
            # hold every later call of the session).
            end_turn()
            return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "route deadline passed")
        if state == "committing" and token.abandon():
            # One transaction: rolled back now, so nothing of it is recorded;
            # the hold below and its row are.
            logger.warning("A commit passed its cap; it is undone and the call held")
            if token.txdb is not None:
                token.txdb.gate.abandon(loop)
            return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "commit passed its cap")
        if state == "finishing" and time.monotonic() >= begun + _ROUTE_DEADLINE_S + _COMMIT_CAP_S:
            break
    if out is not None:
        return out
    state, _at = token.state()
    if state == "finishing":
        # Its final COMMIT is under way and writes the call's row.
        logger.warning("No answer within the route budget")
        return action_response(_not_in_time(action_rules.NOT_IN_TIME_REASON, "route budget passed"),
                               action_rules.HOW_TO_ALLOW_YOURSELF, False)
    # The worker gave up its commit (too little budget left to finish): the
    # hold and its row are what is recorded.
    return _hold_now(request, http_request, action_rules.NOT_IN_TIME_REASON, "commit passed its cap")


# A commit may start its final step (audit rows and COMMIT, a few ms) only
# with this much of the budget left; the route checks its state this often.
_FINISH_MARGIN_S = 0.02
_POLL_S = 0.01




async def _evaluate_full(request, http_request, token: "_Deadline", answer=None, release=None) -> Optional[dict]:
    """The whole evaluation, on a worker loop: compute, then (only when the
    deadline has not passed) commit, then the sequence-rule note. None when
    the deadline passed before the commit. The route runs it in the
    session's turn (see evaluate_egress). ``answer`` gets the result (after
    the sequence-rule note); ``release`` ends the turn when all is done."""
    from securevector.app.services import call_rules

    out = None
    # The session's turn is held by the route (evaluate_egress).
    try:
        try:
            started = call_rules._now()
            out = await _evaluate_egress(request, http_request, token)
            if out is None:
                return None
            # The note is part of the commit: an after-call row for this
            # call (which can follow the answer at once) must find it.
            try:
                audit_session, verified = await _session_binding(http_request, request.session_id)
                await call_rules.after_evaluate(
                    token.txdb or get_database(), request.tool_name, request.runtime_kind, audit_session,
                    request.tool_input or {}, request.cwd, verified=verified, response=out, started=started,
                    prepared=token.prepared)
            except Exception as e:  # noqa: BLE001 - the answer stands
                logger.warning("Call rule note skipped: %s", type(e).__name__)
            # The final commit, unless the route abandoned it at its cap:
            # then everything above is rolled back and the route's hold
            # (with its own row) is what is recorded.
            if not token.finish():
                out = None
                return None
            if token.txdb is not None:
                txdb, token.txdb = token.txdb, None
                await _finish_commit(txdb)
            return out
        except _CommitAbandoned:
            out = None
            return None
        except BaseException:
            # Cancellation included: the answer must not carry a result that
            # was never committed. Always re-raised.
            out = None
            raise
        finally:
            if token.txdb is not None:
                txdb, token.txdb = token.txdb, None
                await _drop_commit(txdb)
    finally:
        if answer is not None and not answer.done():
            answer.set_result(out)
        if release is not None:
            release()


class _CommitAbandoned(BaseException):
    """The route abandoned this commit at its cap; its transaction is gone.
    A BaseException (like a cancellation), so no rule check's own error
    handling mistakes it for a failed check."""


_WRITE_WORDS = ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER")


def _is_write(sql: str) -> bool:
    return bool(sql) and sql.lstrip().upper().startswith(_WRITE_WORDS)


class _Gate:
    """Statements of one commit. Each is queued on the connection's worker
    thread under ``lock`` after checking ``dead``, and the route's abandon
    sets ``dead`` and queues ROLLBACK under the same lock: no statement of
    the commit can run after its rollback.

    The transaction starts at the first write (BEGIN IMMEDIATE), so a commit
    that only reads, the normal allowed call, never takes the write lock."""

    def __init__(self, conn) -> None:
        self.conn = conn
        self.lock = threading.Lock()
        self.dead = False
        self.in_tx = False
        self.began_at = None

    async def begin(self) -> None:
        fut = asyncio.get_running_loop().create_future()
        with self.lock:
            if self.dead:
                raise _CommitAbandoned()
            self.began_at = time.monotonic()      # the cap runs from here (lock wait included)
            self.conn._tx.put_nowait((fut, functools.partial(self.conn._conn.execute, "BEGIN IMMEDIATE")))
        await fut
        self.in_tx = True

    def run(self, fn_name: str, sql: str, parameters):
        from aiosqlite.context import Result
        from aiosqlite.cursor import Cursor

        gate = self

        async def go():
            if not gate.in_tx and _is_write(sql):
                await gate.begin()
            fut = asyncio.get_running_loop().create_future()
            with gate.lock:
                if gate.dead:
                    raise _CommitAbandoned()
                gate.conn._tx.put_nowait((fut, functools.partial(getattr(gate.conn._conn, fn_name), sql,
                                                                 parameters if parameters is not None else [])))
            return Cursor(gate.conn, await fut)

        return Result(go())

    def abandon(self, loop) -> bool:
        """Roll the transaction back now (from the route's loop). False when
        it is already gone."""
        with self.lock:
            if self.dead:
                return False
            self.dead = True
            fut = loop.create_future()
            fut.add_done_callback(lambda f: f.cancelled() or f.exception())
            self.conn._tx.put_nowait((fut, functools.partial(self.conn._conn.execute, "ROLLBACK")))
            return True


class _TxConn:
    """The commit transaction's connection as repositories see it: their
    statements go through the gate, their own ``commit()`` calls do nothing
    (the evaluation commits once, at the end)."""

    def __init__(self, gate: _Gate) -> None:
        self._gate = gate

    def execute(self, sql: str, parameters=None):
        return self._gate.run("execute", sql, parameters)

    def executemany(self, sql: str, parameters):
        return self._gate.run("executemany", sql, parameters)

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None

    @property
    def in_transaction(self) -> bool:
        return True

    def __getattr__(self, name):
        return getattr(self._gate.conn, name)


class _CommitDb:
    """The database as one evaluation's commit sees it: a pooled connection
    of its own, in one transaction. Reads see its own writes. Audit rows are
    kept back and written at the end, with the chain's lock held only from
    their insert to the COMMIT, so the chain stays whole and no lock is held
    while the commit works."""

    def __init__(self, main, conn) -> None:
        self.main = main
        self.conn = conn
        self.gate = _Gate(conn)
        self.db_path = main.db_path
        self._proxy = _TxConn(self.gate)
        self.defer_audit = True
        self.holds_audit_lock = False
        self.deferred: list = []

    async def connect(self):
        return self._proxy

    async def execute(self, sql: str, parameters: tuple = ()):
        return await self.gate.run("execute", sql, parameters)

    async def execute_many(self, sql: str, parameters: list):
        return await self.gate.run("executemany", sql, parameters)

    async def fetch_one(self, sql: str, parameters: tuple = ()):
        cursor = await self.gate.run("execute", sql, parameters)
        try:
            return await cursor.fetchone()
        finally:
            await cursor.close()

    async def fetch_all(self, sql: str, parameters: tuple = ()):
        cursor = await self.gate.run("execute", sql, parameters)
        try:
            return await cursor.fetchall()
        finally:
            await cursor.close()

    @contextlib.asynccontextmanager
    async def transaction(self):
        yield self._proxy

    async def is_connected(self) -> bool:
        return True

    def __getattr__(self, name):
        return getattr(self.main, name)


def _worker_alive(conn) -> bool:
    from securevector.app.database.connection import _worker_alive as alive

    return alive(conn)


_COMMIT_POOL: dict = {}
_COMMIT_POOL_LOCK = threading.Lock()


async def _open_commit(main) -> Optional[_CommitDb]:
    """Begin one evaluation's commit transaction; None when the database is
    not a file this can open a second connection to."""
    import aiosqlite

    path = getattr(main, "db_path", None)
    if not path or str(path) == ":memory:":
        return None
    key = str(path)
    with _COMMIT_POOL_LOCK:
        # Idle connections are kept for the database in use only: another
        # path (a reset, tests) gets its idle ones closed.
        stale = [c for k, conns in _COMMIT_POOL.items() if k != key for c in conns]
        for k in [k for k in _COMMIT_POOL if k != key]:
            del _COMMIT_POOL[k]
        idle = _COMMIT_POOL.setdefault(key, [])
        conn = None
        while idle and conn is None:
            spare = idle.pop()
            # One whose worker thread has ended would never answer: dropped.
            if _worker_alive(spare):
                conn = spare
    for old in stale:
        await _close_quietly(old)
    if conn is None:
        conn = await aiosqlite.connect(key, isolation_level=None)
        await conn.execute("PRAGMA foreign_keys = ON")
        # The lock wait counts against the commit's cap: no use waiting longer.
        await conn.execute(f"PRAGMA busy_timeout = {int(_COMMIT_CAP_S * 1000)}")
        conn.row_factory = aiosqlite.Row
    # No BEGIN here: the transaction starts at the first write (see _Gate).
    return _CommitDb(main, conn)


async def _finish_commit(txdb: _CommitDb) -> None:
    """Write the kept-back audit rows and COMMIT. The write lock is taken
    first (it is held already when the commit wrote anything), then the
    chain's lock, from the first audit insert to the COMMIT: the order every
    audit writer takes them in. A commit that wrote nothing has nothing to
    COMMIT and never took the write lock."""
    from securevector.app.database.repositories.custom_tools import _AUDIT_WRITE_LOCK, CustomToolsRepository

    if txdb.deferred:
        if not txdb.gate.in_tx:
            await txdb.gate.begin()
        async with _AUDIT_WRITE_LOCK:
            txdb.defer_audit = False
            txdb.holds_audit_lock = True
            repo = CustomToolsRepository(txdb)
            for kwargs in txdb.deferred:
                await repo.log_tool_call_audit(**kwargs)
            txdb.deferred = []
            await txdb.gate.run("execute", "COMMIT", None)
    elif txdb.gate.in_tx:
        await txdb.gate.run("execute", "COMMIT", None)
    await _pool_or_close(txdb)


async def _drop_commit(txdb: _CommitDb) -> None:
    """Roll back (unless the route already did, or nothing was written) and
    pool or close."""
    try:
        if txdb.gate.in_tx:
            await txdb.gate.run("execute", "ROLLBACK", None)
    except _CommitAbandoned:
        pass  # the route already rolled this transaction back
    except Exception:  # noqa: BLE001 - the connection is closed below
        txdb.gate.dead = True
    await _pool_or_close(txdb)


async def _pool_or_close(txdb: _CommitDb) -> None:
    conn = txdb.conn
    if not txdb.gate.dead and _worker_alive(conn) and not conn.in_transaction:
        with _COMMIT_POOL_LOCK:
            idle = _COMMIT_POOL.setdefault(str(txdb.db_path), [])
            if len(idle) < 8:
                idle.append(conn)
                return
    await _close_quietly(conn)


async def _close_quietly(conn) -> None:
    if not _worker_alive(conn):
        return  # its worker thread has ended: a close would never be answered
    try:
        await conn.close()
    except Exception:  # noqa: BLE001 - nothing to keep
        pass


_SESSION_QUEUE_MAX = 32
_WORKER_WAIT_S = 0.002
_NEW_SESSION_S = 10.0


class _NewSessions:
    """Session ids first seen less than ``_NEW_SESSION_S`` ago (a bounded
    LRU of first-seen times) and how many of their evaluations are in
    flight: at most half of the workers."""

    def __init__(self, limit: int, remember: int = 4096) -> None:
        self.limit = limit
        self.remember = remember
        self._lock = threading.Lock()
        self._seen: OrderedDict = OrderedDict()
        self._in_flight = 0

    def is_new(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            first = self._seen.get(key)
            if first is None:
                self._seen[key] = first = now
                while len(self._seen) > self.remember:
                    self._seen.popitem(last=False)
            else:
                self._seen.move_to_end(key)
            return now - first < _NEW_SESSION_S

    def take(self) -> bool:
        with self._lock:
            if self._in_flight >= self.limit:
                return False
            self._in_flight += 1
            return True

    def give(self) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)


_NEW_SESSIONS = _NewSessions(limit=4)


class _SessionQueue:
    """One session's turn (calls with no session id share one). ``lock`` is
    held from a call's turn until its evaluation ends; at most
    ``_SESSION_QUEUE_MAX`` calls wait for it."""

    __slots__ = ("lock", "waiting")

    def __init__(self) -> None:
        self.lock = LoopSafeLock()
        self.waiting = 0

    def enter(self) -> bool:
        with _SESSION_QUEUES_GUARD:
            if self.waiting >= _SESSION_QUEUE_MAX:
                return False
            self.waiting += 1
            return True

    def leave(self) -> None:
        with _SESSION_QUEUES_GUARD:
            self.waiting -= 1

    def release_from_any_thread(self, loop) -> None:
        """End the turn from the worker thread. It does not wait for the
        loop that took it: that loop may have stopped (a caller that ran the
        route to completion), and the session's next call would then wait
        its whole deadline and be held."""
        self.lock.release_from_thread(loop)


_SESSION_QUEUES: dict = {}
_SESSION_QUEUES_GUARD = threading.Lock()


def _session_queue(key: str) -> _SessionQueue:
    with _SESSION_QUEUES_GUARD:
        q = _SESSION_QUEUES.get(key)
        if q is None:
            if len(_SESSION_QUEUES) > 2000:
                for k in [k for k, v in _SESSION_QUEUES.items() if not v.waiting and not v.lock.locked()]:
                    del _SESSION_QUEUES[k]
            q = _SESSION_QUEUES[key] = _SessionQueue()
        return q


class _Deadline:
    """Whether an evaluation may commit. The worker claims it before its
    first effect (spending an approval, filing a request, writing the
    audit); the route expires it when the deadline passes. Whichever comes
    first wins, so a late evaluation never commits after its hold was
    answered."""

    __slots__ = ("_lock", "_state", "txdb", "_committed_at", "end_by", "prepared")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = "open"
        self.txdb = None
        self._committed_at = None
        self.end_by = None
        self.prepared = None

    def state(self) -> tuple:
        with self._lock:
            return self._state, self._committed_at

    def claim(self) -> bool:
        """open -> committing: the worker may start its commit."""
        with self._lock:
            if self._state == "open":
                self._state = "committing"
                self._committed_at = time.monotonic()
            return self._state == "committing"

    def expire(self) -> bool:
        """open -> expired (the route, at the deadline): no commit ever."""
        with self._lock:
            if self._state == "open":
                self._state = "expired"
            return self._state == "expired"

    def finish(self) -> bool:
        """committing -> finishing (the worker, right before its final
        commit). False when the route abandoned the commit, or when too
        little of the route's budget is left to finish in (then the commit
        is abandoned here, and the route answers the hold)."""
        with self._lock:
            if self._state == "committing":
                if self.end_by is not None and time.monotonic() > self.end_by:
                    self._state = "abandoned"
                else:
                    self._state = "finishing"
            return self._state == "finishing"

    def abandon(self) -> bool:
        """committing -> abandoned (the route, at the commit cap). False
        when the worker is already finishing."""
        with self._lock:
            if self._state == "committing":
                self._state = "abandoned"
            return self._state == "abandoned"


class _WorkerLoops:
    """Event loops on their own threads, one evaluation each at a time. A
    stage that blocks stalls only its own loop; with every loop busy a call
    is answered with the hold at once instead of queueing. One more loop
    writes the audit rows of holds answered on the main loop."""

    def __init__(self, size: int) -> None:
        self._size = size
        self._lock = threading.Lock()
        self._loops: list = []
        self._busy: list = []
        self._side = None
        self._closing = False

    def begin_close(self) -> None:
        """App shutdown: take no new evaluations (a call is answered with
        the hold at once) and start no loops until ``stop`` has run."""
        with self._lock:
            self._closing = True

    def run_on_each(self, make_coro) -> list:
        """Schedule ``make_coro()`` on every running loop (the side loop
        included); the concurrent futures."""
        with self._lock:
            loops = self._loops + ([self._side] if self._side is not None else [])
        out = []
        for loop in loops:
            coro = make_coro()
            try:
                out.append(asyncio.run_coroutine_threadsafe(coro, loop))
            except RuntimeError:       # that loop is closed
                coro.close()
        return out

    def _start(self):
        if self._loops or self._closing:
            return
        self._threads = []
        for i in range(self._size + 1):
            loop = asyncio.new_event_loop()
            thread = threading.Thread(target=loop.run_forever, name=f"sv-evaluate-{i}", daemon=True)
            thread.start()
            self._threads.append(thread)
            self._loops.append(loop)
        self._side = self._loops.pop()
        self._busy = [False] * self._size

    def stop(self, timeout: float = 2.0) -> None:
        """Stop every loop and its thread (app shutdown), waiting at most
        ``timeout`` in all. The next call starts them again."""
        with self._lock:
            loops = self._loops + ([self._side] if self._side is not None else [])
            threads = getattr(self, "_threads", [])
            self._loops, self._busy, self._side, self._threads = [], [], None, []
        for loop in loops:
            try:
                loop.call_soon_threadsafe(loop.stop)
            except RuntimeError:
                pass  # the loop is already closed, so already stopped
        end = time.monotonic() + timeout
        for thread in threads:
            thread.join(max(0.0, end - time.monotonic()))
        for loop, thread in zip(loops, threads[:len(loops)]):
            if not thread.is_alive() and not loop.is_closed():
                loop.close()
        with self._lock:
            self._closing = False

    def submit(self, coro) -> Optional[concurrent.futures.Future]:
        with self._lock:
            self._start()
            free = None if self._closing else next((i for i, b in enumerate(self._busy) if not b), None)
            if free is None:
                coro.close()
                return None
            self._busy[free] = True

        async def run():
            try:
                return await coro
            finally:
                with self._lock:
                    self._busy[free] = False

        return asyncio.run_coroutine_threadsafe(run(), self._loops[free])

    def side(self, coro) -> bool:
        """Run ``coro`` on the side loop, without waiting for it. False
        (``coro`` closed, not run) when the side loop is stopped for shutdown."""
        with self._lock:
            self._start()
            side = self._side
        if side is None:
            coro.close()
            return False
        try:
            asyncio.run_coroutine_threadsafe(coro, side)
        except RuntimeError:
            coro.close()
            return False
        return True

    def free(self) -> int:
        with self._lock:
            return self._busy.count(False) if self._loops else self._size


_EVAL_LOOPS = _WorkerLoops(8)


def _not_in_time(reason: str, why: str):
    import dataclasses

    return dataclasses.replace(action_rules.not_in_time(), reason=reason, evidence=why)


def _hold_now(request, http_request, reason: str, why: str) -> dict:
    """The unreadable-command hold, answered at once; its audit row (a short
    preview, not the text) is written on the side loop."""
    decision = _not_in_time(reason, why)
    if _app_closed(http_request):
        # Asked after shutdown began: no loop is started for its row.
        return action_response(decision, action_rules.HOW_TO_ALLOW_YOURSELF, False)
    with _SIDE_LOCK:
        if _SIDE["backlog"] >= _SIDE_BACKLOG_MAX:
            # A flood of held calls: counted, and named in the next row
            # written, so the rows cannot crowd out real decisions.
            _SIDE["skipped"] += 1
            return action_response(decision, action_rules.HOW_TO_ALLOW_YOURSELF, False)
        _SIDE["backlog"] += 1
    if not _EVAL_LOOPS.side(_audit_hold(request, http_request, decision, why)):
        with _SIDE_LOCK:              # shutting down: never queued
            _SIDE["backlog"] -= 1
    return action_response(decision, action_rules.HOW_TO_ALLOW_YOURSELF, False)


def _app_closed(http_request) -> bool:
    """True once this app's shutdown began (server/app.py sets it)."""
    state = getattr(getattr(http_request, "app", None), "state", None)
    return getattr(state, "evaluation_closed", False) is True


_SIDE_BACKLOG_MAX = 256
_SIDE = {"backlog": 0, "skipped": 0}
_SIDE_LOCK = threading.Lock()


def _side_backlog() -> int:
    with _SIDE_LOCK:
        return _SIDE["backlog"]


async def _drain_side(timeout: float = 5.0) -> None:
    """Wait until the hold rows queued on the side loop are written and the
    leftover work of calls answered with the not-in-time hold has ended
    (tests: before the database is closed)."""
    from securevector.app.services import heavy_compute

    end = time.monotonic() + timeout
    while time.monotonic() < end and (_side_backlog() or _EVAL_LOOPS.free() < _EVAL_LOOPS._size
                                      or heavy_compute.busy()):
        await asyncio.sleep(0.01)


_SHUTDOWN_INFLIGHT_S = 1.0     # in-flight evaluations finish or reach their deadline
_SHUTDOWN_FLUSH_S = 1.0        # queued hold rows are written
_SHUTDOWN_LOOP_CLOSE_S = 0.6   # each loop's own connections, closed on that loop
_SHUTDOWN_POOL_S = 0.3         # idle commit connections
_SHUTDOWN_STOP_S = 0.3         # the loop threads
_SHUTDOWN_WORKERS_S = 0.8      # the large-input worker processes


async def _close_conn(conn, timeout: float) -> None:
    """Close a DatabaseConnection (or a bare aiosqlite connection) within
    ``timeout``; when its lock is not free in time, the underlying
    connection is closed directly so its thread does not outlive the app."""
    try:
        if hasattr(conn, "disconnect"):
            try:
                await asyncio.wait_for(conn.disconnect(), timeout)
                return
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                raw, conn._connection = getattr(conn, "_connection", None), None
                if raw is not None:
                    await asyncio.wait_for(raw.close(), timeout)
            return
        await asyncio.wait_for(conn.close(), timeout)
    except (asyncio.TimeoutError, Exception):  # noqa: BLE001 - shutdown continues
        logger.debug("A connection did not close in time at shutdown", exc_info=True)


async def _close_this_loop(timeout: float) -> None:
    """Run on each evaluation loop at shutdown: cancel what still runs on
    it (each unwinds and lets go of what it holds), then close the database
    connections this loop's thread opened, on this loop."""
    me = asyncio.current_task()
    others = [t for t in asyncio.all_tasks() if t is not me and not t.done()]
    end = time.monotonic() + timeout
    for t in others:
        t.cancel()
    if others:
        await asyncio.wait(others, timeout=timeout / 2)
    ident = threading.get_ident()
    with _OWN_CONNS_LOCK:
        mine = [_OWN_CONNS.pop(k) for k in [k for k in _OWN_CONNS if k[2] == ident]]
    for conn in mine:
        await _close_conn(conn, max(0.05, end - time.monotonic()))


async def shutdown_evaluation(timeout: float = _SHUTDOWN_INFLIGHT_S) -> None:
    """App shutdown, every wait bounded: take no new evaluations; let those
    in flight finish or reach their deadline (at most ``timeout``, never
    over a second); write the queued hold rows (at most a second); close
    each loop's own connections on that loop, then the idle commit
    connections; then, whatever happened, stop the loops and the
    large-input worker processes. About 4 s at the very most. Never raises."""
    from securevector.app.services import heavy_compute

    _EVAL_LOOPS.begin_close()
    try:
        end = time.monotonic() + max(0.0, min(timeout, _SHUTDOWN_INFLIGHT_S))
        while time.monotonic() < end and _EVAL_LOOPS.free() < _EVAL_LOOPS._size:
            await asyncio.sleep(0.01)
        _SIDE_FAST["on"] = True
        end = time.monotonic() + _SHUTDOWN_FLUSH_S
        while time.monotonic() < end and _side_backlog():
            await asyncio.sleep(0.005)
        futures = _EVAL_LOOPS.run_on_each(lambda: _close_this_loop(_SHUTDOWN_LOOP_CLOSE_S - 0.1))
        if futures:
            await asyncio.wait([asyncio.wrap_future(f) for f in futures], timeout=_SHUTDOWN_LOOP_CLOSE_S)
        with _OWN_CONNS_LOCK:          # opened on a thread that is not a loop's (tests)
            own = list(_OWN_CONNS.values())
            _OWN_CONNS.clear()
        with _COMMIT_POOL_LOCK:
            pooled = [c for conns in _COMMIT_POOL.values() for c in conns]
            _COMMIT_POOL.clear()
        if own or pooled:
            await asyncio.wait([asyncio.ensure_future(_close_conn(c, _SHUTDOWN_POOL_S - 0.05))
                                for c in own + pooled], timeout=_SHUTDOWN_POOL_S)
    except Exception:  # noqa: BLE001 - shutdown continues
        logger.debug("Evaluation shutdown failed", exc_info=True)
    finally:
        try:
            await asyncio.to_thread(_EVAL_LOOPS.stop, _SHUTDOWN_STOP_S)
        except Exception:  # noqa: BLE001
            logger.debug("Stopping the evaluation loops failed", exc_info=True)
        try:
            await asyncio.wait_for(asyncio.to_thread(heavy_compute.shutdown, _SHUTDOWN_WORKERS_S),
                                   _SHUTDOWN_WORKERS_S + 0.2)
        except Exception:  # noqa: BLE001
            logger.debug("Stopping the worker processes failed", exc_info=True)
        _SIDE_FAST["on"] = False


# Connections of their own for the side loop's writes and for compute's
# reads, so neither queues behind the shared connection: a write waiting for
# the database's write lock there would hold up every read behind it.
_OWN_CONNS: dict = {}
_OWN_CONNS_LOCK = threading.Lock()


async def _own_db(main, role: str):
    """A DatabaseConnection to ``main``'s file for ``role`` on this thread
    (``main`` itself when it is not a file). Those kept for another file (a
    reset, tests) are closed."""
    from securevector.app.database.connection import DatabaseConnection

    path = getattr(main, "db_path", None)
    if not path or str(path) == ":memory:" or not isinstance(main, DatabaseConnection):
        return main
    key = (str(path), role, threading.get_ident())
    stale = []
    with _OWN_CONNS_LOCK:
        conn = _OWN_CONNS.get(key)
        if conn is None:
            for k in [k for k in _OWN_CONNS if k[0] != str(path)]:
                stale.append(_OWN_CONNS.pop(k))
            conn = _OWN_CONNS[key] = DatabaseConnection(path)
    for old in stale:
        try:
            await old.disconnect()
        except Exception:  # noqa: BLE001 - nothing to keep
            pass
    return conn


_SIDE_GAP_S = 0.01
_SIDE_FAST = {"on": False}
_SIDE_PACE: dict = {}


def _side_pace() -> asyncio.Lock:
    """The side loop's write turn (one lock per loop)."""
    loop = asyncio.get_running_loop()
    lock = _SIDE_PACE.get(loop)
    if lock is None:
        _SIDE_PACE.clear()
        lock = _SIDE_PACE[loop] = asyncio.Lock()
    return lock


async def _audit_hold(request, http_request, decision, why: str) -> None:
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository

    try:
        with _SIDE_LOCK:
            skipped, _SIDE["skipped"] = _SIDE["skipped"], 0
        preview = {"not_read": why}
        if skipped:
            preview["also"] = f"{skipped} more calls held at once, not recorded one by one"
        audit_session, _verified = await _session_binding(http_request, request.session_id)
        cands = policy_check.tool_candidates(request.tool_name)
        # One side write at a time, with a gap after each: back-to-back
        # writes would keep SQLite's write lock busy, and a commit waiting
        # for it (its busy handler sleeps between tries) could miss its cap.
        async with _side_pace():
            await CustomToolsRepository(await _own_db(get_database(), "side")).log_tool_call_audit(
                tool_id=(cands[0] if cands else request.tool_name)[:200],
                function_name=str(request.tool_name)[:200], action="block",
                reason=f"{decision.rule_id} ({decision.effect}): {decision.reason}",
                args_preview=json.dumps(preview), runtime_kind=request.runtime_kind,
                session_id=audit_session, request_id=request.request_id,
            )
            if not _SIDE_FAST["on"]:   # at shutdown no commit competes: no gap
                await asyncio.sleep(_SIDE_GAP_S)
    except Exception as e:  # noqa: BLE001 - the hold stands; the audit is best effort
        logger.warning("Hold audit write failed: %s", type(e).__name__)
    finally:
        with _SIDE_LOCK:
            _SIDE["backlog"] -= 1


async def _evaluate_egress(request: EvaluateRequest, http_request: Request = None,
                           token: Optional["_Deadline"] = None):
    """Decide a tool call's network destinations.

    Returns `{action, network_capable, verdicts, coverage}`. When
    `network_capable` is false the caller should treat this as a no-op — the
    vast majority of tool calls (Read/Edit/Glob/Grep) never reach here at all
    because the plugin short-circuits before calling.
    """
    try:
        # Compute reads on a connection of its own, so they never wait behind
        # a write on the shared one; the commit opens its own (see below).
        db = await _own_db(get_database(), "read") if token is not None else get_database()
        repo = EgressRepository(db)
        policy = await _load_policy(repo)

        # A task the app launched binds its session with its own hook
        # token; see _session_binding.
        audit_session, verified = await _session_binding(http_request, request.session_id)
        # A session the app did not launch (no hook token, no task bound to
        # the id): a hold files an exact-call request from the terminal pool.
        # A call with no session id is never one: its hold is a plain block.
        terminal = await _terminal_session(db, audit_session, verified)

        # COMPUTE: reads and pure work only. Nothing below changes any state
        # until the commit point.
        ctx = EgressContext(
            origin_git_host=request.origin_git_host,
            runtime_kind=request.runtime_kind,
            session_id=audit_session,
            local_app_port=_app_port(http_request),
            local_proxy_port=_proxy_port(),
        )
        # First-seen detection only matters under the hardened preset, and the
        # query is not free, so it is loaded only when it will be read.
        if policy.preset == "hardened":
            ctx.known_hosts = await repo.known_hosts()
        # Session host grants: only for a local policy and a well-formed
        # session id, and scoped to this harness + session by the query.
        jit = JitAccessRepository(db)
        grantable = verified and _grantable_session(policy, audit_session)
        if grantable:
            try:
                grants = await jit.active_host_grants(request.session_id, request.runtime_kind)
                ctx.host_grants = {h: g["id"] for h, g in grants.items()}
            except Exception as e:  # noqa: BLE001 - no grants, never an allow
                logger.warning("Host grant lookup failed; none applied: %s", type(e).__name__)
        heavy = await _heavy_compute(db, request, http_request, audit_session, policy, ctx, token) \
            if token is not None else None
        if heavy is _LATE:
            # No worker process was free before the deadline: the route has
            # answered the hold, and nothing is read here instead.
            return None
        if heavy is not None:
            # Read in worker processes (a large input): same answers, and the
            # app's interpreter stays free for other calls.
            decision, evaluation, token.prepared = heavy
        else:
            decision = await _action_decision(db, request, http_request, audit_session)
            evaluation = None
        if heavy is None and (decision is None or decision.effect == "hold"):
            # A hold may be lifted by an "Allow once" approval: the outbound
            # rules are read now so the commit has nothing left to work out.
            evaluation = await asyncio.to_thread(
                evaluate_tool_call, request.tool_name, _analysed_input(request.tool_input or {}), policy, ctx,
                mcp_endpoint=request.mcp_endpoint, pack=_pack(),
            )
            # The sequence rules read facts the decision thread works out.
            await _primed()
            if token is not None:
                # The input-sized part of the sequence-rule note, here and
                # not in the commit (which is then short writes).
                from securevector.app.services import call_rules as _cr

                token.prepared = await asyncio.to_thread(
                    _cr.prepare_note, request.tool_name, request.tool_input or {}, audit_session, request.cwd,
                    _cr._machine_home(), request.runtime_kind)

        # COMMIT: only when the deadline has not passed. A late evaluation
        # stops here: no approval spent, no request filed, no audit row.
        if token is not None and not token.claim():
            return None
        if token is not None:
            # Every write below is one transaction, undone if the commit
            # passes its cap (see evaluate_egress).
            token.txdb = await _open_commit(db)
            if token.txdb is not None:
                db = token.txdb
                repo = EgressRepository(db)
                jit = JitAccessRepository(db)

        # Default protection: the action rules run before the outbound
        # rules, for every tool call. A stop or a hold answers here; a hold
        # lifted by an "Allow once" approval continues to the checks below.
        action_out, lifted_rule = await _action_rules_check(db, request, http_request, audit_session, verified,
                                                            terminal=terminal, decision=decision)
        if action_out is not None:
            await _match_preflight_now_or_later(http_request, request, audit_session, verified, db=db)
            return action_out
        if evaluation is None:
            return {"action": ALLOW, "network_capable": False, "reason": None, "coverage": None, "verdicts": []}
        # A loopback port the person named in their own prompt for this
        # session is expected: no probe note for it (log-only rule only).
        _drop_named_loopback_notes(evaluation, audit_session)

        if evaluation.network_capable and evaluation.verdicts:
            await repo.log_attempts(
                evaluation.verdicts,
                tool_name=request.tool_name,
                runtime_kind=request.runtime_kind,
                session_id=audit_session,
                request_id=request.request_id,
                session_verified=verified,
            )

        # A blocked promotable host files a request in that session's
        # Approval inbox, the same queue tool-level denies use. Best effort:
        # the block stands whether or not the request could be filed.
        if grantable and evaluation.blocked:
            await _file_host_requests(jit, evaluation.verdicts, policy, request)

        # Match the call against this session's recent pre-flight checks.
        # Metrics only: the verdict above always stands (no fast path).
        await _match_preflight_now_or_later(http_request, request, audit_session, verified, db=db)

        # Response rung 3, active mode: a call this check allows that is in
        # the step-up class waits for a human approval (filed here). Shadow
        # mode only counts it. Never turns a block into anything else.
        action, reason = evaluation.action, evaluation.reason
        # A publish a person approved once (the action rules' hold) is not
        # blocked again by the outbound publish rule for that same call.
        if (lifted_rule == action_rules.R_PUBLISH and action == BLOCK and evaluation.verdicts
                and all(v.rule_id == _OUTBOUND_PUBLISH_RULE for v in evaluation.verdicts if v.action == BLOCK)):
            action, reason = ALLOW, "Approved once in SecureVector."
        # Named call-time rules (credential then network, outside content
        # then credential or network): On mode holds a verified session's
        # call and files one request; otherwise the event is recorded. An
        # MCP tool counts even when no remote endpoint is known here.
        from securevector.app.services import call_rules
        # "Allow once": the exact call a human approved (same session, tool
        # and argument fingerprint) passes the holds below one time, and the
        # grant is spent here. Only a verified session binding can use it,
        # and only while every hold that fires now is one the approved
        # request was filed for; otherwise the call is held as normal and the
        # grant stays unspent. A different call, or a second run of the same
        # one, is held again.
        once = False
        rule_check = evaluation.network_capable or call_rules.network_capable(
            request.tool_name, request.runtime_kind)
        if rule_check and action == ALLOW and audit_session and (verified or terminal):
            try:
                term_fp = terminal_holds.fingerprint(
                    request.runtime_kind, _tool_key(request.tool_name), request.tool_input or {},
                    request.cwd) if terminal else None
                if await response_rungs.once_grant_for(
                        db, audit_session, request.runtime_kind, request.tool_name, request.tool_input or {},
                        fingerprint=term_fp):
                    fired = await response_rungs.holds_now(
                        db, request.tool_name, request.tool_input or {}, request.runtime_kind, audit_session,
                        [v.attempt.host for v in evaluation.verdicts], verified=verified,
                        rung_check=evaluation.network_capable and verified, rule_check=True, terminal=terminal)
                    once = await response_rungs.take_once(
                        db, audit_session, request.runtime_kind, request.tool_name, request.tool_input or {},
                        verified=verified, fired=fired, terminal_fingerprint=term_fp)
            except Exception as e:  # noqa: BLE001 - not used (stricter): the holds below decide
                logger.warning("Allow once check skipped: %s", type(e).__name__)
                once = False
        if (evaluation.network_capable or call_rules.network_capable(request.tool_name, request.runtime_kind)
                or call_rules.watching(audit_session)) and action == ALLOW and audit_session and not once:
            try:
                rule, filed = await call_rules.check_network_detail(
                    db, request.tool_name, request.runtime_kind, audit_session, request.tool_input or {},
                    verified=verified, file=True, cwd=request.cwd, terminal=terminal,
                    trimmed=request.input_trimmed)
            except Exception as e:  # noqa: BLE001 - never an allow: the check-failed hold
                raise _RuleCheckFailed("call rule check", e) from e
            if rule and not filed:
                # Held, but no approval request exists (the session's hourly
                # limit was reached): say so, the way an action hold does.
                held = SimpleNamespace(effect="hold", rule_id=rule, title=call_rules.RULE_NAMES[rule],
                                       evidence=None, reason=call_rules.HOLD_NOT_FILED[rule])
                how = action_rules.HOW_TO_ALLOW_YOURSELF
                if terminal:
                    note = await terminal_holds.blocked_note(
                        db, session_id=audit_session, runtime_kind=request.runtime_kind,
                        tool_name=request.tool_name, tool_input=request.tool_input or {}, cwd=request.cwd,
                        trimmed=request.input_trimmed)
                    if note:
                        how = f"{note} {how}"
                return action_response(held, how, False)
            if rule:
                action = BLOCK
                reason = call_rules.HOLD_NETWORK[rule]
        if evaluation.network_capable and action == ALLOW and audit_session and not once:
            try:
                kind = await response_rungs.check_call(
                    db, request.tool_name, request.tool_input or {}, request.runtime_kind,
                    audit_session, [v.attempt.host for v in evaluation.verdicts], file=True,
                )
            except Exception as e:  # noqa: BLE001 - never an allow: the check-failed hold
                raise _RuleCheckFailed("response rung check", e) from e
            if kind:
                action = BLOCK
                reason = ("This session is at step-up: this call needs a human approval. "
                          "A request was filed in SecureVector, Tool Permissions.")

        return {
            "action": action,
            "network_capable": evaluation.network_capable,
            "reason": reason,
            "coverage": evaluation.coverage,
            "verdicts": [
                {
                    "host": v.attempt.host,
                    "operation": v.attempt.operation,
                    "kind": v.attempt.kind,
                    "action": v.action,
                    "rule_id": v.rule_id,
                    "rule_title": v.rule_title,
                    "severity": v.severity,
                    "reason": v.reason,
                    "remediation": v.remediation,
                    "promotable": v.promotable,
                    "confidence": v.attempt.confidence,
                }
                for v in evaluation.verdicts
            ],
        }
    except _CommitAbandoned:
        # Not an error: the route abandoned this commit at its cap and has
        # answered (and recorded) the hold; its transaction is rolled back.
        logger.info("Abandoned commit stopped")
        raise
    except Exception as e:  # noqa: BLE001 - never an allow: the check-failed hold
        where = e.where if isinstance(e, _RuleCheckFailed) else "evaluation"
        kind = e.kind if isinstance(e, _RuleCheckFailed) else type(e).__name__
        logger.error("Rule check failed (%s): %s", where, kind)
        if token is not None and not token.claim():
            return None
        decision = _check_failed(where, kind)
        audit_db = (token.txdb if token is not None else None) or get_database()
        try:
            audit_session, _verified = await _session_binding(http_request, request.session_id)
        except Exception:  # noqa: BLE001 - the row is written without a session
            audit_session = None
        await _audit_action(audit_db, request, decision, audit_session)
        return action_response(decision, action_rules.HOW_TO_ALLOW_YOURSELF, False)


# ========================================================== action rules ===

_OUTBOUND_PUBLISH_RULE = "sv.egress.package_publish"
# Shown to the person with an action hold: a tool-wide approval does not lift it.
_ONCE_ONLY = "Only Allow once lets this exact call run."

# Files each session downloaded recently, for the "downloaded file run" rule.
# Kept in memory only: lost when the app restarts, which is acceptable (the
# rule then simply has nothing to match until the next download).
_DOWNLOAD_TTL_S = 30 * 60
# Per-session limit. When it is reached the OLDEST paths are kept and new
# ones are dropped (until entries expire), so a burst of downloads cannot push
# an earlier one out of memory. A file fetched and run in the same command is
# caught by the download-run rule without this memory.
_DOWNLOAD_PATHS_PER_SESSION = 200
_DOWNLOAD_SESSIONS = 2000
_DOWNLOADS: "OrderedDict[str, OrderedDict[str, float]]" = OrderedDict()


def _now() -> float:
    return time.time()


_DOWNLOADS_LOCK = threading.Lock()


def _remember_downloads(session_key: str, paths) -> None:
    with _DOWNLOADS_LOCK:
        _remember_downloads_locked(session_key, paths)


def _remember_downloads_locked(session_key: str, paths) -> None:
    if not session_key or not paths:
        return
    now = _now()
    per = _DOWNLOADS.get(session_key)
    if per is None:
        per = OrderedDict()
        _DOWNLOADS[session_key] = per
    _DOWNLOADS.move_to_end(session_key)
    cutoff = now - _DOWNLOAD_TTL_S
    for p in [p for p, t in per.items() if t < cutoff]:
        del per[p]
    for p in paths:
        if p in per:
            per[p] = now
        elif len(per) < _DOWNLOAD_PATHS_PER_SESSION:
            per[p] = now
    while len(_DOWNLOADS) > _DOWNLOAD_SESSIONS:
        _DOWNLOADS.popitem(last=False)


def _recent_downloads(session_key: Optional[str]) -> list:
    with _DOWNLOADS_LOCK:
        return _recent_downloads_locked(session_key)


def _recent_downloads_locked(session_key: Optional[str]) -> list:
    per = _DOWNLOADS.get(session_key) if session_key else None
    if not per:
        return []
    cutoff = _now() - _DOWNLOAD_TTL_S
    for p in [p for p, t in per.items() if t < cutoff]:
        del per[p]
    return list(per)
_ACTION_SEVERITY = {"stop": "high", "hold": "medium"}


def _machine_home() -> Optional[str]:
    try:
        home = os.path.expanduser("~")
    except Exception:  # noqa: BLE001 - unknown home
        return None
    return home if home and home != "~" else None


async def _action_protection_on(db) -> bool:
    from securevector.app.database.repositories.settings import SettingsRepository

    try:
        return bool((await SettingsRepository(db).get()).action_protection_enabled)
    except Exception as e:  # noqa: BLE001 - the rules stay on when the setting cannot be read
        logger.warning("Action protection setting unreadable; rules stay on: %s", type(e).__name__)
        return True


def _tool_key(tool_name: str) -> str:
    cands = policy_check.tool_candidates(tool_name)
    return (cands[0] if cands else str(tool_name)).lower()


async def _audit_action(db, request, decision, audit_session) -> None:
    """One chained tool-call audit row per stop or hold (action ``block``).
    The args preview is redacted by the repository."""
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository

    try:
        preview = json.dumps(request.tool_input or {}, default=str)[:8192]
    except (TypeError, ValueError):
        preview = None
    cands = policy_check.tool_candidates(request.tool_name)
    try:
        await CustomToolsRepository(db).log_tool_call_audit(
            tool_id=(cands[0] if cands else request.tool_name)[:200],
            function_name=str(request.tool_name)[:200], action="block",
            reason=f"{decision.rule_id} ({decision.effect}): {decision.reason}",
            args_preview=preview, runtime_kind=request.runtime_kind, session_id=audit_session,
            request_id=request.request_id,
        )
    except Exception as e:  # noqa: BLE001 - the decision stands; the audit is best effort
        logger.warning("Action rule audit write failed: %s", type(e).__name__)


def action_response(decision, how_to_allow: str, request_filed: bool) -> dict:
    """The block answer for a stop or a hold. ``action``, ``reason`` and the
    blocking verdict keep the shape older Guard plugins read; ``decision``,
    ``rule_id``, ``title`` and ``how_to_allow`` are for current ones."""
    return {
        "action": BLOCK,
        "decision": decision.effect,
        "rule_id": decision.rule_id,
        "title": decision.title,
        "how_to_allow": how_to_allow,
        "request_filed": request_filed,
        "evidence": decision.evidence,
        "network_capable": False,
        "reason": f"{decision.title}: {decision.reason} {how_to_allow}",
        "coverage": None,
        "verdicts": [{
            "host": None, "operation": None, "kind": "action", "action": BLOCK,
            "rule_id": decision.rule_id, "rule_title": decision.title,
            "severity": _ACTION_SEVERITY.get(decision.effect, "medium"),
            "reason": decision.reason, "remediation": how_to_allow,
            "promotable": False, "confidence": None,
        }],
    }


_LOOPBACK_PROBE_RULE = "sv.egress.loopback_service_probe"


def _drop_named_loopback_notes(evaluation, session_id) -> None:
    """Remove log-only loopback probe verdicts for ports the person named in
    a prompt of this session (services.prompt_ports)."""
    if not session_id or not evaluation.verdicts:
        return
    from securevector.app.services import prompt_ports

    kept = [v for v in evaluation.verdicts
            if not (v.rule_id == _LOOPBACK_PROBE_RULE and v.action != BLOCK
                    and prompt_ports.named(session_id, getattr(v.attempt, "port", None)))]
    if len(kept) != len(evaluation.verdicts):
        evaluation.verdicts[:] = kept


async def _terminal_session(db, audit_session, verified) -> bool:
    """A session id with no verified binding and no app task bound to it."""
    if verified or not audit_session:
        return False
    try:
        from securevector.app.services import call_rules

        return not await call_rules._is_bound(db, audit_session)
    except Exception:  # noqa: BLE001 - not a terminal session: a plain block
        return False


# The action decision runs on worker threads, never on the event loop: one
# slow decision must not stall every session, and Guard plugins allow a call
# when the app does not answer in 400 ms. A decision gets 250 ms; past that
# the answer is the unreadable-command hold. A thread cannot be stopped, so an
# overrunning decision keeps its slot until it ends; with every slot taken a
# new call gets the same hold at once instead of a new thread.
_DECIDE_DEADLINE_S = 0.2
_DECIDE_SLOTS_MAX = 8   # one per worker loop
_DECIDE_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=_DECIDE_SLOTS_MAX,
                                                     thread_name_prefix="sv-action-decide")
_DECIDE_TAKEN = {"count": 0}
_DECIDE_LOCK = threading.Lock()


def _decide_slots_free() -> int:
    with _DECIDE_LOCK:
        return _DECIDE_SLOTS_MAX - _DECIDE_TAKEN["count"]


_PRIMED: contextvars.ContextVar = contextvars.ContextVar("sv_action_primed", default=None)
_BACKGROUND: set = set()


async def _primed() -> None:
    """Wait (without holding the event loop) for the decision thread to
    work out this call's facts for the sequence rules."""
    primed = _PRIMED.get()
    if primed is not None:
        try:
            await asyncio.wrap_future(primed)
        except Exception:  # noqa: BLE001 - the rules work it out themselves
            pass


_LATE = object()
_HEAVY_SLOT_POLL_S = 0.005


async def _heavy_compute(db, request, http_request, audit_session, policy, ctx, token=None):
    """(decision, evaluation, prepared note) for a large input, read in the
    worker processes (services/heavy_compute.py) in two parts side by side;
    None for a small input, or while the processes are still starting (both
    read in this process).

    Once the processes are warm, a large input is not read in this process
    (that would hold the interpreter for hundreds of ms and make every
    other call late): when they are busy the call waits for a free slot
    while its deadline is open, and gets ``_LATE`` when it passes first."""
    from securevector.app.services import call_rules as cr
    from securevector.app.services import heavy_compute as hc

    if _input_chars(request.tool_input, hc.HEAVY_CHARS) <= hc.HEAVY_CHARS or not hc.ready():
        # Small, or the processes are still starting (a cold start takes
        # longer than the deadline): read in this process.
        return None
    # One large call per session in the pool at a time (hc.take).
    slot_key = request.session_id or ""
    while not hc.take(slot_key):
        if token is not None and token.state()[0] != "open":
            return _LATE
        await asyncio.sleep(_HEAVY_SLOT_POLL_S)
    try:
        tool_input = request.tool_input or {}
        loop = asyncio.get_running_loop()
        pool = hc.pool()
        memory_key = audit_session or None
        recent = _recent_downloads(memory_key) if memory_key else []
        home = _machine_home()
        decide_part = None
        if await _action_protection_on(db):
            decide_part = loop.run_in_executor(
                pool, hc.decide_part, request.tool_name, tool_input, request.cwd, home, request.runtime_kind,
                recent, _app_port(http_request), bool(memory_key))
        remembered = cr._remembered_env(audit_session, cr._now()) if audit_session else set()
        outbound_part = loop.run_in_executor(
            pool, hc.outbound_part, request.tool_name, _analysed_input(tool_input), tool_input, policy, ctx,
            request.mcp_endpoint, audit_session, request.cwd, cr._machine_home(), request.runtime_kind, remembered)
        decision, downloads = None, []
        if decide_part is not None:
            try:
                decision, downloads = await decide_part
            except Exception as e:  # noqa: BLE001 - never an allow: the check-failed hold
                raise _RuleCheckFailed("action rules", e) from e
        evaluation, prepared = await outbound_part
        if downloads and memory_key:
            _remember_downloads(memory_key, downloads)
        return decision, evaluation, prepared
    finally:
        hc.give(slot_key)


def _analysed_input(tool_input: dict) -> dict:
    """The input the outbound rules read: a shell command with its quoted
    data here-document bodies left out (file content, never run or sent)."""
    from securevector.app.services.tool_inputs import strip_data_heredocs

    out = tool_input
    for key in ("command", "cmd", "script"):
        value = tool_input.get(key)
        if isinstance(value, str) and "<<" in value:
            stripped = strip_data_heredocs(value)
            if stripped is not value:
                out = dict(out)
                out[key] = stripped
    return out


_PREFLIGHT_INLINE_CHARS = 16 * 1024
_PREFLIGHT_MAX_CHARS = 64 * 1024
_HEAVY_WARMED = {"done": False}


async def _match_preflight_now_or_later(http_request, request, audit_session, verified, db=None) -> None:
    """Pre-flight matching is metrics only. A small call is matched before
    the answer, inside the commit (``db``); a large one after it, so its
    canonical form (worked out on a thread) never delays the answer."""
    size = _input_chars(request.tool_input, _PREFLIGHT_MAX_CHARS)
    if size <= _PREFLIGHT_INLINE_CHARS:
        await _match_preflight(http_request, request, audit_session, verified, db=db)
        return
    if size > _PREFLIGHT_MAX_CHARS:
        # Metrics only, and the canonical form of an input this size costs
        # every other call interpreter time: not matched.
        return
    task = asyncio.get_running_loop().create_task(
        _match_preflight(http_request, request, audit_session, verified))
    _BACKGROUND.add(task)
    task.add_done_callback(_BACKGROUND.discard)


def _input_chars(value, stop: int) -> int:
    """Characters of text in ``value``, counted until ``stop`` is passed."""
    total, stack, nodes = 0, [value], 0
    while stack and total <= stop and nodes < _ROUTE_INPUT_MAX_NODES:
        item = stack.pop()
        nodes += 1
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return total


def _decide_work(answer, primed, tool_name, tool_input, cwd, home, runtime_kind, recent, app_port, remember):
    """Runs on a decision thread: the decision goes to ``answer`` as soon as
    it is made; the files an allowed call downloads are worked out after
    that and returned, outside the deadline. Frees its slot when it ends,
    however late."""
    try:
        try:
            decision = action_rules.decide(tool_name, tool_input, cwd=cwd, home=home, runtime_kind=runtime_kind,
                                           recent_downloads=recent, app_port=app_port)
        except BaseException as e:  # noqa: BLE001 - handed to the waiting route
            answer.set_exception(e)
            primed.set_result(None)
            raise
        answer.set_result(decision)
        if decision is None:
            from securevector.app.services import call_rules

            call_rules.prime(tool_name, tool_input, cwd, home)
        primed.set_result(None)
        if decision is None and remember:
            return action_rules.downloaded_paths(tool_name, tool_input, cwd=cwd, home=home,
                                                 recent_downloads=recent)
        return []
    finally:
        with _DECIDE_LOCK:
            _DECIDE_TAKEN["count"] -= 1


async def _decide_in_time(request, home, recent, app_port, memory_key):
    """``action_rules.decide`` off the event loop with a deadline; the
    unreadable-command hold when it does not answer in time or no decision
    slot is free. Downloads of an allowed call are remembered for
    ``memory_key`` when the thread finishes them, after the answer."""
    with _DECIDE_LOCK:
        full = _DECIDE_TAKEN["count"] >= _DECIDE_SLOTS_MAX
        if not full:
            _DECIDE_TAKEN["count"] += 1
    if full:
        logger.warning("Action decision slots are full; answering the in-time hold")
        return action_rules.not_in_time()
    answer: concurrent.futures.Future = concurrent.futures.Future()
    primed: concurrent.futures.Future = concurrent.futures.Future()
    _PRIMED.set(primed)
    try:
        work = _DECIDE_POOL.submit(_decide_work, answer, primed, request.tool_name, request.tool_input or {}, request.cwd,
                                   home, request.runtime_kind, list(recent), app_port, bool(memory_key))
    except Exception:
        with _DECIDE_LOCK:
            _DECIDE_TAKEN["count"] -= 1
        raise
    if memory_key:
        loop = asyncio.get_running_loop()

        def remember(done) -> None:
            try:
                paths = done.result()
            except Exception:  # noqa: BLE001 - a failed or cancelled decision: nothing to remember
                return
            if paths:
                loop.call_soon_threadsafe(_remember_downloads, memory_key, paths)

        work.add_done_callback(remember)
    try:
        return await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(answer)), _DECIDE_DEADLINE_S)
    except asyncio.TimeoutError:
        logger.warning("Action decision passed its deadline; answering the in-time hold")
        return action_rules.not_in_time()


async def _action_decision(db, request, http_request, audit_session):
    """The action rules' decision for this call (compute only), or None."""
    try:
        if not await _action_protection_on(db):
            return None
        home = _machine_home()
        memory_key = audit_session or None
        recent = _recent_downloads(memory_key) if memory_key else []
        return await _decide_in_time(request, home, recent, _app_port(http_request), memory_key)
    except Exception as e:  # noqa: BLE001 - never an allow: the check-failed hold
        raise _RuleCheckFailed("action rules", e) from e


class _RuleCheckFailed(Exception):
    """A rule check raised. The call gets the check-failed hold, never an
    allow; the audit row and the log name the exception type only (its
    message can carry the call's own text)."""

    def __init__(self, where: str, exc: BaseException) -> None:
        super().__init__(where)
        self.where = where
        self.kind = type(exc).__name__


def _check_failed(where: str, kind: str):
    import dataclasses

    return dataclasses.replace(
        action_rules._decision(action_rules.R_CHECK_FAILED, f"{where}: {kind}"),
        reason=f"SecureVector could not finish checking this call ({where}: {kind}).")


_UNSET = object()


async def _action_rules_check(db, request, http_request, audit_session, verified, terminal=False,
                              decision=_UNSET):
    """(response or None, rule id lifted by an "Allow once" or None).

    A stop is a block. A hold for a verified session files one approval
    request bound to this exact call (the response rung queue, so "Allow
    once" applies) and is a block until a person approves it. A terminal
    session (see `_terminal_session`) files an exact-call request from the
    terminal pool; any other unverified claim gets a block that says to run
    the command yourself. Errors mean no opinion: the outbound rules still run."""
    if decision is _UNSET:
        decision = await _action_decision(db, request, http_request, audit_session)
    if decision is None:
        return None, None
    how = decision.how_to_allow
    filed = False
    if decision.effect == "hold":
        how = action_rules.HOW_TO_ALLOW_YOURSELF
        if verified and audit_session:
            try:
                if await response_rungs.take_once(
                        db, audit_session, request.runtime_kind, request.tool_name, request.tool_input or {},
                        verified=verified, fired={decision.rule_id}):
                    return None, decision.rule_id
                key = _tool_key(request.tool_name)
                fingerprint = response_rungs.call_fingerprint(key, request.tool_input or {})
                req = await response_rungs.file_request(
                    db, key, request.tool_name, request.runtime_kind, audit_session,
                    justification=f"{decision.title}: {decision.reason} {_ONCE_ONLY}",
                    call_fingerprint=fingerprint,
                    call_preview=response_rungs.call_preview(request.tool_input or {}),
                    held_by=decision.rule_id, bind_call=True)
                filed = bool(req) and req.get("call_fingerprint") == fingerprint
            except Exception as e:  # noqa: BLE001 - the hold stands without a request
                logger.warning("Could not file the action hold request: %s", type(e).__name__)
                filed = False
            if filed:
                how = action_rules.HOW_TO_ALLOW_APPROVE
        elif terminal:
            try:
                fp = terminal_holds.fingerprint(request.runtime_kind, _tool_key(request.tool_name),
                                                request.tool_input or {}, request.cwd)
                if await response_rungs.take_once(
                        db, audit_session, request.runtime_kind, request.tool_name, request.tool_input or {},
                        verified=False, fired={decision.rule_id}, terminal_fingerprint=fp):
                    return None, decision.rule_id
                asked = await terminal_holds.ask(
                    db, session_id=audit_session, runtime_kind=request.runtime_kind,
                    tool_name=request.tool_name, tool_input=request.tool_input or {}, cwd=request.cwd,
                    trimmed=request.input_trimmed, held_by=decision.rule_id,
                    justification=f"{decision.title}: {decision.reason} {_ONCE_ONLY}",
                    rule_title=decision.title, rule_reason=decision.reason)
                filed = asked.filed
                if asked.note:
                    how = f"{asked.note} {how}"
            except Exception as e:  # noqa: BLE001 - the hold stands without a request
                logger.warning("Could not file the terminal hold request: %s", type(e).__name__)
                filed = False
            if filed:
                how = action_rules.HOW_TO_ALLOW_APPROVE
    await _audit_action(db, request, decision, audit_session)
    return action_response(decision, how, filed), None


# ========================================================== host grants ===

# Fixed rule titles for the rules the engine writes itself; baseline titles
# come from the pack. Stored audit rows carry the rule id only.
_FIXED_RULE_TITLES = {
    "policy.denylist": "Explicitly denied destination",
    "preset.contained": "Not on the contained-run allowlist",
    "preset.hardened_write": "Unapproved write destination",
    "grant.session_host": "Approved for this session",
}


def _rule_title(rule_id: Optional[str]) -> Optional[str]:
    if not rule_id:
        return None
    if rule_id in _FIXED_RULE_TITLES:
        return _FIXED_RULE_TITLES[rule_id]
    for rule in _pack():
        if rule.get("id") == rule_id:
            return rule.get("title")
    return None


_HOST_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def _normalize_host(raw: Optional[str]) -> Optional[str]:
    """A bare host name or IP literal, lowercased, or None when it is not one.

    No scheme, path, port, wildcard or whitespace: a list entry already
    covers its subdomains, and anything else would be matched as a literal
    string that no real host ever equals.
    """
    host = (raw or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return None
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    labels = host.split(".")
    if all(_HOST_LABEL_RE.match(label) for label in labels):
        return host
    return None


def _app_port(http_request) -> Optional[int]:
    """The port this app is serving on, for the control-API self check."""
    try:
        return int(http_request.url.port) if http_request is not None and http_request.url.port else None
    except Exception:  # noqa: BLE001
        return None


def _proxy_port() -> Optional[int]:
    """The LLM proxy's port when main.py set it (SV_PROXY_PORT); else None,
    and the rule uses the app's port + 1."""
    try:
        return int(os.environ["SV_PROXY_PORT"]) if os.environ.get("SV_PROXY_PORT") else None
    except ValueError:
        return None


async def _session_binding(http_request, session_id: Optional[str]):
    """(session id to record, verified) for an evaluate call.

    The body's session_id alone is not verified, so it is recorded but not
    treated as bound to a session. A task the app
    launched carries SV_TERMINAL_TASK_ID / SV_TERMINAL_HOOK_TOKEN, which the
    Guard hooks send as X-SV-Terminal-Task / X-SV-Terminal-Hook:

    - token valid and that task's session is this session: verified; host
      grants apply and blocks file inbox requests.
    - a token is sent but it is not this session's: the claim is refused
      and the row is recorded with no session binding.
    - no token (a Guard plugin from before 6.1.0, or a linked or external
      session, which has none): the row keeps its session id as in 6.0.0,
      so the per-session counts, Egress list and Tool calls still work, but
      it is unverified: no grant applies, no inbox request is filed, and it
      can never be granted from.
    """
    if not session_id or not _EVAL_SESSION_ID_RE.match(session_id):
        return None, False
    manager = None
    headers = {}
    if http_request is not None:
        manager = getattr(getattr(http_request.app, "state", None), "terminal_manager", None)
        headers = http_request.headers
    if manager is None:
        return session_id, False
    task_id = headers.get("x-sv-terminal-task") or ""
    token = headers.get("x-sv-terminal-hook") or ""
    if not task_id and not token:
        return session_id, False
    try:
        expected = manager.hook_token(task_id) if task_id else None
        if expected and token and secrets.compare_digest(
            token.encode("utf-8", "surrogateescape"), expected.encode("utf-8")
        ):
            task = await manager.store.get_task(task_id)
            if task and task.get("session_id") == session_id:
                return session_id, True
            if task and not task.get("session_id"):
                # The task's own token, before the hook relay has recorded
                # its session (first PreToolUse racing the start event):
                # keep the claim as unverified rather than drop the binding.
                return session_id, False
    except Exception as e:  # noqa: BLE001 - unverified is the safe answer
        logger.warning("Egress session binding check failed: %s", e)
        return None, False
    logger.warning("Egress call session token did not match; recorded unbound")
    return None, False


async def _match_preflight(http_request, request, audit_session, verified, db=None) -> None:
    try:
        task_id = None
        if verified and http_request is not None:
            task_id = http_request.headers.get("x-sv-terminal-task") or None
        await policy_check.consume_for_call(
            db or get_database(), request.tool_name, request.tool_input or {},
            task_id=task_id, verified=verified, harness=request.runtime_kind,
            harness_session_id=audit_session,
        )
    except Exception as e:  # noqa: BLE001 - metrics only, never the verdict
        logger.warning("Pre-flight match skipped: %s", type(e).__name__)


def _grantable_session(policy: EgressPolicy, session_id: Optional[str]) -> bool:
    """Host grants exist only for a local policy and a real session id.

    A synced policy is an organization decision; like a synced tool deny
    without `requestable`, it is not overridable from this device.
    """
    return bool(
        session_id and _SESSION_ID_RE.match(session_id)
        and (policy.source or "local") == "local"
    )


async def _file_host_requests(jit, verdicts, policy, request) -> None:
    seen = set()
    for v in verdicts:
        host = _normalize_host(v.attempt.host) or ""
        if v.action != BLOCK or not v.promotable or not host or host in seen:
            continue
        seen.add(host)
        try:
            await jit.create_host_request(
                host, v.rule_id, v.reason, request.runtime_kind,
                request.session_id, rule_source="local",
            )
        except Exception as e:  # noqa: BLE001 - the block stands regardless
            logger.warning("Could not file host approval request: %s", e)


class HostGrantRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    session_id: str = Field(..., min_length=1, max_length=128)
    duration: str = Field(..., pattern="^(15m|1h|session)$")


async def _grant_owner(http_request, session_id: str) -> dict:
    """The launched, non-archived task whose current session this is, or a
    403. A grant is keyed to a session the app can hold its Guard to; a
    linked or external session has no hook token, so a grant for it could
    never apply and must not be minted."""
    manager = None
    if http_request is not None:
        manager = getattr(getattr(http_request.app, "state", None), "terminal_manager", None)
    task = None
    if manager is not None:
        try:
            task = await manager.store.task_for_session(session_id)
        except Exception as e:  # noqa: BLE001 - no owner, no grant
            logger.warning("Grant owner lookup failed: %s", e)
            task = None
    if not task or task.get("origin") == "linked" or task.get("archived_at"):
        raise HTTPException(
            status_code=403,
            detail="A host can be approved only for a session launched from "
                   "this app and still on the board.",
        )
    return task


@router.post("/egress/grants")
async def grant_host(
    body: HostGrantRequest,
    http_request: Request = None,
    x_sv_ui_token: Optional[str] = Header(None),
):
    """Approve a blocked host for one session: 15 min, 1 hour or the rest of
    the session. Never device-wide (that is /egress/promote).

    Human-only (the same per-run UI token as JIT decisions), only for a
    session a launched task owns right now, and only for a host that task's
    Guard actually had blocked by a promotable rule. The harness comes from
    that audit row, not from the client.
    """
    await decisions.require_person(http_request, x_sv_ui_token)
    host = _normalize_host(body.host)
    if not host:
        raise HTTPException(status_code=400, detail="Invalid host")
    if not _SESSION_ID_RE.match(body.session_id):
        raise HTTPException(status_code=400, detail="Invalid session id")
    await _grant_owner(http_request, body.session_id)
    db = get_database()
    repo = EgressRepository(db)
    policy = await _load_policy(repo)
    if not _grantable_session(policy, body.session_id):
        raise HTTPException(
            status_code=403,
            detail="This egress policy is managed by your organization; "
                   "a host cannot be approved from this device.",
        )
    block = await repo.session_block(body.session_id, host)
    if not block:
        raise HTTPException(
            status_code=404, detail="No blocked call to this host in this session")
    if block.get("rule_id") in EgressRepository.NON_PROMOTABLE_RULES:
        raise HTTPException(
            status_code=403,
            detail=f"{block.get('rule_id')} cannot be approved; it needs a policy edit.",
        )
    try:
        grant = await JitAccessRepository(db).grant_host(
            host, block.get("rule_id"), block.get("reason"),
            block.get("runtime_kind"), body.session_id, body.duration,
        )
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))
    if not grant:
        raise HTTPException(status_code=409, detail="Could not create the grant")
    logger.info("Egress host grant recorded by local-user")
    return {"grant": grant}


# ================================================================= policy ===


class PolicyPatch(BaseModel):
    preset: Optional[str] = None
    allowlist: Optional[list] = None
    denylist: Optional[list] = None
    fail_closed: Optional[bool] = None
    ci_profile: Optional[bool] = None
    baseline_enabled: Optional[bool] = None


@router.get("/egress/policy")
async def get_policy():
    repo = EgressRepository(get_database())
    row = await repo.get_active_policy()
    if not row:
        raise HTTPException(status_code=404, detail="No active egress policy")
    return row


@router.patch("/egress/policy")
async def patch_policy(patch: PolicyPatch, x_sv_ui_token: Optional[str] = Header(None),
                       http_request: Request = None):
    # A preset or list change is a person's decision, like a JIT approval.
    await decisions.require_person(http_request, x_sv_ui_token)
    if patch.preset is not None and patch.preset not in VALID_PRESETS:
        raise HTTPException(
            status_code=400,
            detail=f"preset must be one of {', '.join(VALID_PRESETS)}",
        )
    repo = EgressRepository(get_database())
    row = await repo.get_active_policy()
    if not row:
        raise HTTPException(status_code=404, detail="No active egress policy")
    await repo.update_policy(
        row["id"], preset=patch.preset, allowlist=patch.allowlist,
        denylist=patch.denylist, fail_closed=patch.fail_closed,
        ci_profile=patch.ci_profile, baseline_enabled=patch.baseline_enabled,
    )
    return await repo.get_active_policy()


class DenyHostRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)


@router.post("/egress/denylist")
async def add_denied_host(
    body: DenyHostRequest,
    x_sv_ui_token: Optional[str] = Header(None),
    http_request: Request = None,
):
    """Add one host to Denied destinations. Validated, then deny-everywhere:
    the next call from any session to it (or a subdomain) is blocked."""
    await decisions.require_person(http_request, x_sv_ui_token)
    host = _normalize_host(body.host)
    if not host:
        raise HTTPException(status_code=400, detail="Invalid host")
    repo = EgressRepository(get_database())
    row = await repo.get_active_policy()
    if not row:
        raise HTTPException(status_code=404, detail="No active egress policy")
    await repo.add_denied_host(row["id"], host)
    return await repo.get_active_policy()


@router.post("/egress/denylist/remove")
async def remove_denied_host(
    body: DenyHostRequest,
    x_sv_ui_token: Optional[str] = Header(None),
    http_request: Request = None,
):
    """Remove one host from Denied destinations."""
    await decisions.require_person(http_request, x_sv_ui_token)
    host = _normalize_host(body.host)
    if not host:
        raise HTTPException(status_code=400, detail="Invalid host")
    repo = EgressRepository(get_database())
    row = await repo.get_active_policy()
    if not row:
        raise HTTPException(status_code=404, detail="No active egress policy")
    if not await repo.remove_denied_host(row["id"], host):
        raise HTTPException(status_code=404, detail="Host is not on the denylist")
    return await repo.get_active_policy()


class PromoteRequest(BaseModel):
    host: str


@router.post("/egress/promote")
async def promote_destination(
    request: PromoteRequest, x_sv_ui_token: Optional[str] = Header(None),
    http_request: Request = None,
):
    """Allow a previously-blocked destination. The deny-time promotion path.

    This is the mechanism that keeps the policy maintainable. Nobody authors an
    allowlist from a blank page; everybody clicks allow when something they
    recognise gets stopped.

    Device-wide and permanent, so human-only: the same UI token as JIT
    decisions.
    """
    await decisions.require_person(http_request, x_sv_ui_token)
    host = _normalize_host(request.host)
    if not host:
        raise HTTPException(status_code=400, detail="Invalid host")
    repo = EgressRepository(get_database())
    row = await repo.get_active_policy()
    if not row:
        raise HTTPException(status_code=404, detail="No active egress policy")
    if not await repo.promote_host(row["id"], host):
        raise HTTPException(status_code=400, detail="Invalid host")
    return {"ok": True, "policy": await repo.get_active_policy()}


# ================================================================== audit ===


@router.get("/egress/audit")
async def get_audit(limit: int = 100, action: Optional[str] = None):
    repo = EgressRepository(get_database())
    return {"rows": await repo.recent(limit=limit, action=action)}


@router.get("/egress/destinations")
async def get_destinations(days: int = 30):
    """The blast-radius inventory: every external host the agents reached."""
    repo = EgressRepository(get_database())
    rows = await repo.destination_inventory(days=days)
    return {
        "window_days": days,
        "distinct_hosts": len(rows),
        "write_capable": sum(1 for r in rows if (r.get("writes") or 0) > 0),
        "destinations": rows,
    }


_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
# The session id an evaluate call may carry. OpenClaw session keys can hold
# a channel address ("+1555...", "@topic", "#thread") and run up to 200
# characters (the plugin's cut). Used only as a query parameter.
_EVAL_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:+@#-]{1,200}$")


@router.get("/egress/sessions/{session_id}/destinations")
async def get_session_destinations(session_id: str, limit: int = 50):
    """The hosts one session reached, blocked ones first.

    Scoped to a single session so an attached terminal can show the reach of
    the task in front of the operator instead of the whole machine's history.
    The id is pattern-checked rather than passed straight through: it arrives
    from a path segment and ends up in a query parameter.
    """
    if not _SESSION_ID_RE.match(session_id or ""):
        raise HTTPException(status_code=400, detail="Invalid session id")
    db = get_database()
    repo = EgressRepository(db)
    rows = await repo.session_destinations(session_id, limit=limit)
    # The rule behind each blocked host, and whether this session may approve
    # it (with any grant already in force). A failed grant read leaves the
    # rows without one rather than failing the panel.
    try:
        grants = await JitAccessRepository(db).active_host_grants(
            session_id, any_runtime=True)
    except Exception:  # noqa: BLE001
        grants = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("rule_id"):
            row["rule_title"] = _rule_title(row.get("rule_id"))
        # Grantable only from a block the launched task's Guard wrote with
        # its hook token; a Guard from before 6.1.0 or a linked session is
        # listed, never approved from here.
        row["promotable"] = bool((row.get("blocked") or 0) > 0
                                 and row.get("verified_blocked")
                                 and not row.get("hard_blocked")
                                 and row.get("rule_id") not in EgressRepository.NON_PROMOTABLE_RULES)
        grant = grants.get(str(row.get("host") or "").lower())
        if grant:
            row["grant"] = {k: grant.get(k) for k in ("id", "duration", "expires_at", "granted_at")}
    # `observed` rows were reached without passing the evaluator (a harness's
    # own web tool fires no hook). They are counted separately, and the
    # consent flag travels with them: with transcript reading off the list is
    # not "nothing happened", it is "nothing was read".
    return {
        "session_id": session_id,
        "distinct_hosts": len(rows),
        "blocked_hosts": sum(1 for r in rows if (r.get("blocked") or 0) > 0),
        # Refused calls, one per call however many hosts it named: the same
        # count the traces list folds into a run's `blocked`.
        "blocked_calls": await repo.session_blocked_call_count(session_id),
        "observed_calls": sum((r.get("observed") or 0) for r in rows),
        "transcript_consent": codex_web_observer.consent_granted(),
        "destinations": rows,
    }


@router.get("/egress/blast-radius")
async def get_blast_radius(days: int = 30, new_within_days: int = 7):
    """How far the agents on this machine can reach.

    The headline number. It stays meaningful when the policy is working and
    nothing is being blocked, which a blocked-events counter does not.
    """
    repo = EgressRepository(get_database())
    return await repo.blast_radius(days=days, new_within_days=new_within_days)


@router.get("/egress/scope")
async def get_scope_expansion(days: int = 7):
    """Sessions whose egress *shape* is unusual, regardless of destination.

    Alert-only by design. A rate threshold is a heuristic, and a heuristic that
    halts legitimate work is a heuristic that gets switched off; destination
    policy is what blocks, this only says where to look.
    """
    repo = EgressRepository(get_database())
    sessions = await repo.session_scope(days=days)
    known = len(await repo.known_hosts())
    return {
        "window_days": days,
        **egress_scope.summarize([egress_scope.assess(s, known) for s in sessions]),
    }


class ReplayRequest(BaseModel):
    """A candidate policy to test against recorded history."""

    preset: str
    allowlist: Optional[list] = None
    denylist: Optional[list] = None
    ci_profile: Optional[bool] = None
    baseline_enabled: Optional[bool] = None
    days: int = 30


@router.post("/egress/replay")
async def replay_candidate_policy(request: ReplayRequest):
    """What a stricter policy would have done to this machine's own history.

    This is what makes Hardened and Contained enableable. Switching presets
    blind is an unbounded bet on tomorrow's workflow; replay converts it into a
    number the operator can look at first.
    """
    if request.preset not in VALID_PRESETS:
        raise HTTPException(
            status_code=400,
            detail=f"preset must be one of {', '.join(VALID_PRESETS)}",
        )
    repo = EgressRepository(get_database())
    current = await _load_policy(repo)
    candidate = EgressPolicy(
        preset=request.preset,
        # Default to the live lists so replay answers "switch the preset",
        # which is the question actually being asked, rather than "switch the
        # preset and simultaneously discard every promotion I have made".
        allowlist=request.allowlist if request.allowlist is not None else current.allowlist,
        denylist=request.denylist if request.denylist is not None else current.denylist,
        ci_profile=current.ci_profile if request.ci_profile is None else request.ci_profile,
        baseline_enabled=(
            current.baseline_enabled if request.baseline_enabled is None
            else request.baseline_enabled
        ),
    )
    rows = await repo.attempts_for_replay(days=request.days)
    result = replay_policy(rows, candidate, current=current, pack=_pack())
    return {**result, "window_days": request.days, "summary": summarize_replay(result)}


@router.get("/egress/policy-health")
async def get_policy_health(days: int = 30):
    """Promotion rate. A policy whose denials are all promoted is mis-set.

    Surfacing our own false-positive rate is the alternative to waiting for the
    user to disable the feature.
    """
    repo = EgressRepository(get_database())
    return await repo.promotion_rate(days=days)


# ====================================================== containment proof ===


@router.get("/egress/proof/preflight")
async def get_preflight():
    """Exactly what the proof will do, for a security team to read first."""
    return preflight_manifest()


@router.post("/egress/proof")
async def run_proof(trigger: str = "manual"):
    """Run the containment self-test and persist the chained verdict."""
    if trigger not in ("manual", "scheduled", "policy_change"):
        raise HTTPException(status_code=400, detail="Invalid trigger")
    try:
        repo = EgressRepository(get_database())
        policy = await _load_policy(repo)
        # Captured before the new proof lands, so the diff compares this run to
        # the last one rather than to itself.
        previous = await repo.latest_proof()
        result = await run_containment_proof(policy)
        saved = await repo.save_proof(
            probes=result["probes"],
            verdict=result["verdict"],
            coverage=result["coverage"],
            trigger=trigger,
            policy_preset=result["policy_preset"],
        )
        # Drift is computed on every run rather than on request. A regression
        # nobody asked about is exactly the regression worth surfacing.
        drift = diff_proofs(previous, {**result, **saved})
        return {**result, **saved, "drift": drift}
    except Exception as e:
        logger.error("Containment proof failed: %s", e)
        raise HTTPException(status_code=500, detail=f"Containment proof failed: {e}")


@router.get("/egress/proof/latest")
async def get_latest_proof():
    repo = EgressRepository(get_database())
    proof = await repo.latest_proof()
    if not proof:
        raise HTTPException(status_code=404, detail="No containment proof has been run")
    return proof


@router.get("/egress/proof/history")
async def get_proof_history(limit: int = 20):
    repo = EgressRepository(get_database())
    return {"proofs": await repo.proof_history(limit=limit)}


@router.get("/egress/proof/drift")
async def get_containment_drift():
    """What changed between the last two proofs.

    Reports the regression that is easy to see (a contained path now reaches)
    and the one that is not: a path still contained, but no longer by us. Both
    proofs say "contained" in that case, and the guarantee has still moved to a
    control this policy does not manage.
    """
    repo = EgressRepository(get_database())
    proofs = await repo.recent_proofs_full(limit=2)
    current = proofs[0] if proofs else None
    previous = proofs[1] if len(proofs) > 1 else None
    return diff_proofs(previous, current)


# ============================================================ attestation ===


async def _proof_for_export(proof_id: Optional[str]):
    repo = EgressRepository(get_database())
    if proof_id:
        proof = await repo.get_proof(proof_id)
    else:
        proofs = await repo.recent_proofs_full(limit=2)
        proof = proofs[0] if proofs else None
    if not proof:
        raise HTTPException(status_code=404, detail="No containment proof found")
    proofs = await repo.recent_proofs_full(limit=2)
    previous = next((p for p in proofs if p["id"] != proof["id"]), None)
    return proof, diff_proofs(previous, proof)


@router.get("/egress/proof/export.json")
async def export_proof_json(proof_id: Optional[str] = None):
    proof, drift = await _proof_for_export(proof_id)
    return PlainTextResponse(
        egress_attestation.to_json(proof, drift),
        media_type="application/json",
        headers={
            "Content-Disposition":
                f"attachment; filename=containment-proof-{proof['id'][:8]}.json"
        },
    )


@router.get("/egress/proof/export.csv")
async def export_proof_csv(proof_id: Optional[str] = None):
    proof, drift = await _proof_for_export(proof_id)
    return StreamingResponse(
        iter([egress_attestation.to_csv(proof, drift)]),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                f"attachment; filename=containment-proof-{proof['id'][:8]}.csv"
        },
    )


@router.get("/egress/proof/export.md")
async def export_proof_markdown(proof_id: Optional[str] = None):
    """The attestation a security reviewer reads.

    Ordered verdict, then what was NOT tested, then results. A reviewer who
    stops after the second section has still read the part that stops this
    document being overstated downstream.
    """
    proof, drift = await _proof_for_export(proof_id)
    return PlainTextResponse(
        egress_attestation.to_markdown(proof, drift),
        media_type="text/markdown",
        headers={
            "Content-Disposition":
                f"attachment; filename=containment-proof-{proof['id'][:8]}.md"
        },
    )


def _describe_match(match: dict) -> list:
    """Turn a rule's `match` block into lines an operator can read.

    The YAML is written for the evaluator, not for a person: `is_publish: true`
    and `cidrs: [...]` say nothing to someone deciding whether to switch preset.
    Rendering happens here rather than in JS so the page cannot drift from the
    pack it claims to be describing.
    """
    if not isinstance(match, dict):
        return []
    out = []
    ops = match.get("operation")
    if ops:
        out.append("Applies to: " + ", ".join(ops) + " operations only")
    if match.get("is_publish"):
        out.append("Any package or registry publish (pypi, npm, cargo, docker, gem)")
    for key, label in (("hosts", "Hosts"), ("host_suffixes", "Host suffixes"),
                       ("cidrs", "Address ranges")):
        vals = match.get(key)
        if vals:
            out.append(f"{label}: " + ", ".join(str(v) for v in vals))
    if match.get("kinds"):
        out.append("Command kinds: " + ", ".join(match["kinds"]))
    if match.get("inline_remote"):
        out.append("Remote given as a literal URL on the command line")
    if match.get("foreign_git_remote"):
        out.append("Target host differs from the repository's origin")
    if match.get("exclude_ports_from_settings"):
        out.append("SecureVector's own port is never matched")
    return out


# Preset semantics live next to the evaluator that implements them
# (`core/egress/engine.py`), so this endpoint describes what the code does
# rather than restating marketing copy that can fall out of step with it.
_PRESET_SEMANTICS = {
    "baseline": {
        "label": "Baseline",
        "adds": [
            "Reads are recorded and allowed — never blocked.",
            "Only the rule pack below denies anything.",
        ],
    },
    "hardened": {
        "label": "Hardened",
        "adds": [
            "Everything Baseline denies, plus:",
            "Every write must be to an allowlisted host, or it is denied.",
            "An operation SecureVector cannot classify counts as a write. "
            + "Guessing 'read' on an opaque protocol is the assumption that makes "
            + "containment theatre.",
            "Reads still flow. Needs tuning: preview the impact first.",
        ],
    },
    "contained": {
        "label": "Contained",
        "adds": [
            "Everything Baseline denies, plus:",
            "Only allowlisted destinations are reachable at all — reads included.",
            "Intended for a single run, not as a permanent setting.",
        ],
    },
}


@router.get("/egress/presets")
async def get_presets():
    """What each preset actually enforces, rule by rule.

    The preset selector previously offered three one-line blurbs and no way to
    see what any of them would do. An operator cannot consent to 'needs tuning'
    without the list, so the list ships with the selector.
    """
    pack = load_baseline_pack()
    rules = [
        {
            "id": r.get("id"),
            "title": r.get("title"),
            "severity": r.get("severity"),
            # log_only is not a denial and must not be rendered as one.
            "effect": r.get("effect"),
            "matches": _describe_match(r.get("match") or {}),
            "rationale": (r.get("rationale") or "").strip(),
            "remediation": (r.get("remediation") or "").strip(),
            "ci_exempt": bool(r.get("ci_exempt")),
        }
        for r in pack
    ]

    # No active policy row still means Baseline applies — `_load_policy`
    # already encodes that, so reuse it rather than defaulting separately.
    active = "baseline"
    try:
        policy = await _load_policy(EgressRepository(get_database()))
        active = (policy.preset or "baseline").lower()
    except Exception as e:  # noqa: BLE001 - the page still renders without it
        logger.warning("Could not read active egress policy: %s", e)

    return {
        "active": active,
        "pack_loaded": bool(rules),
        "presets": [
            {
                "id": pid,
                "label": meta["label"],
                "active": pid == active,
                "adds": meta["adds"],
                # Every preset inherits the pack; showing it once per preset is
                # what makes "Baseline, plus..." checkable rather than asserted.
                "rules": rules,
            }
            for pid, meta in _PRESET_SEMANTICS.items()
        ],
    }
