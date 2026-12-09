"""
Response rungs 1 to 3 for one governed session: observe, flag, step-up.

A rung only ever adds an approval. This module computes and records a rung
per session. Only rung 3 in active mode changes anything: calls in the
step-up class (see `step_up_kind`) wait for a human approval in that one
session. Nothing here allows a call, stops a session or touches another
session. Mode is per harness, `shadow` by default; active mode can be set
only after a completed shadow period (or an explicit early end).

`step()` is pure (state, signals, now -> state) so the same logic replays
offline over recorded sessions. `evaluate()` gathers the signals from the
drift row, the setup checks and the pre-flight decisions, then records the
transition and one audit row. Nothing here logs request or hook values.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

from securevector.app.database.repositories.jit_access import HOLD_LIMIT_S
from securevector.app.utils.loop_safe import LoopSafeLock
from securevector.app.services import session_drift as drift

logger = logging.getLogger(__name__)

TOOL_ID = "sv.response_rung"

OBSERVE, FLAG, STEP_UP = 1, 2, 3
RUNG_WORDS = {OBSERVE: "observe", FLAG: "flag", STEP_UP: "step-up"}

MODE_OFF = "off"
MODE_SHADOW = "shadow"
MODE_ACTIVE = "active"
MODES = (MODE_OFF, MODE_SHADOW, MODE_ACTIVE)

# Only the last days of test mode decide whether a "Not needed" mark blocks
# switching to On.
UNINTENDED_WINDOW_DAYS = 7
SETTINGS_CHANGED_NOTE = "Settings changed. Review before relying on holds."
# What the credential then network rule does until a mode is chosen.
CRED_DEFAULT_NOTE = "Until you choose: credential rule On for home credentials, Test for project .env files."


def _mode_harnesses() -> dict:
    """Every agent tool the app has a Guard plugin or a launcher for, with
    its label. One list: the alert wording table, which names them all."""
    from securevector.app.services.egress_alerts import HARNESS_WORDS

    return dict(HARNESS_WORDS)


MODE_HARNESSES = _mode_harnesses()

SIG_DRIFT = "drift"
SIG_CONFIG = "config"
SIG_DENY = "deny"

CONSECUTIVE = 2             # computes in the band before a rung is earned
DENY_WINDOW_MIN = 10
DENY_STEP_UP = 3
DOWN_FROM_3_BELOW = 60
DOWN_FROM_2_BELOW = 30
QUIET_MINUTES = 5           # no signal of the higher rung before stepping down
COOLDOWN_MINUTES = 10

SHADOW_MIN_SESSIONS = 10
SHADOW_MIN_DAYS = 7

FEEDBACK_NOT_NEEDED = "not_needed"
_UNINTENDED_FEEDBACK = (FEEDBACK_NOT_NEEDED, drift.FEEDBACK_NORMAL)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _parse(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def config_signature() -> str:
    """Changes when the drift weights or bands change; shadow restarts then."""
    raw = json.dumps([sorted(drift.WEIGHTS.items()), drift.WATCH_FROM, drift.HIGH_FROM,
                      drift.SCORING_VERSION])
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


@dataclass(frozen=True)
class Signals:
    """What one evaluation sees. Counts and states only, no names."""

    band: Optional[str] = None
    score: Optional[int] = None
    computed_at: str = ""            # identifies one drift compute
    config_moved: bool = False       # setup changed or is unapproved mid-session
    config_red: bool = False         # a red-class change (hooks, mcp, permissions, plugins)
    deny_attempts: int = 0           # attempts after deny in the last 10 minutes


@dataclass
class RungState:
    rung: int = OBSERVE
    reasons: list = field(default_factory=list)
    since: str = ""
    last_drift_at: str = ""
    streak_watch: int = 0
    streak_high: int = 0
    last_r2_at: str = ""
    last_r3_at: str = ""
    cooldown_until: str = ""
    cooldown_kinds: list = field(default_factory=list)
    pinned: bool = False
    peak_rung: int = OBSERVE


def _above_watch(band: Optional[str]) -> bool:
    return band in (drift.BAND_WATCH, drift.BAND_HIGH)


def target_for(state: RungState, sig: Signals) -> tuple:
    """(rung, {signal kinds per rung}) the signals call for right now."""
    kinds = {OBSERVE: set(), FLAG: set(), STEP_UP: set()}
    if state.streak_high >= CONSECUTIVE:
        kinds[STEP_UP].add(SIG_DRIFT)
    elif state.streak_watch >= CONSECUTIVE:
        kinds[FLAG].add(SIG_DRIFT)
    if sig.config_moved:
        if sig.config_red and _above_watch(sig.band):
            kinds[STEP_UP].add(SIG_CONFIG)
        else:
            kinds[FLAG].add(SIG_CONFIG)
    if sig.deny_attempts >= DENY_STEP_UP or (sig.deny_attempts >= 1 and _above_watch(sig.band)):
        kinds[STEP_UP].add(SIG_DENY)
    elif sig.deny_attempts >= 1:
        kinds[FLAG].add(SIG_DENY)
    rung = STEP_UP if kinds[STEP_UP] else FLAG if kinds[FLAG] else OBSERVE
    return rung, kinds


def step(state: RungState, sig: Signals, now: datetime) -> RungState:
    """One evaluation. Returns a new state; never touches the verdict."""
    s = RungState(**vars(state))
    s.reasons = list(state.reasons)
    s.cooldown_kinds = list(state.cooldown_kinds)
    if s.pinned:
        return s
    stamp = _iso(now)
    # A drift compute counts once, however often it is read.
    if sig.computed_at and sig.computed_at != s.last_drift_at:
        s.last_drift_at = sig.computed_at
        s.streak_watch = s.streak_watch + 1 if _above_watch(sig.band) else 0
        s.streak_high = s.streak_high + 1 if sig.band == drift.BAND_HIGH else 0
    target, kinds = target_for(s, sig)
    if kinds[STEP_UP]:
        s.last_r3_at = stamp
    if kinds[STEP_UP] or kinds[FLAG]:
        s.last_r2_at = stamp
    cooling = bool(s.cooldown_until) and stamp < s.cooldown_until
    if target > s.rung:
        fired = kinds[target] | (kinds[FLAG] if target == STEP_UP else set())
        # During cooldown only a different signal kind may step up again.
        if cooling and fired and fired <= set(s.cooldown_kinds):
            return s
        s.rung = target
        s.reasons = sorted(kinds[target])
        s.since = stamp
    elif target < s.rung:
        score = sig.score if sig.score is not None else 0
        quiet = timedelta(minutes=QUIET_MINUTES)
        if s.rung == STEP_UP and score < DOWN_FROM_3_BELOW and _quiet(s.last_r3_at, now, quiet):
            _step_down(s, STEP_UP - 1, kinds, now)
        elif s.rung == FLAG and score < DOWN_FROM_2_BELOW and _quiet(s.last_r2_at, now, quiet):
            _step_down(s, FLAG - 1, kinds, now)
    else:
        if target > OBSERVE:
            s.reasons = sorted(kinds[target])
    s.peak_rung = max(s.peak_rung, s.rung)
    return s


def _quiet(last: str, now: datetime, quiet: timedelta) -> bool:
    prev = _parse(last)
    return prev is None or now - prev >= quiet


def _step_down(s: RungState, to: int, kinds: Mapping, now: datetime) -> None:
    live = set(s.cooldown_kinds) if s.cooldown_until and _iso(now) < s.cooldown_until else set()
    s.cooldown_kinds = sorted(live | set(s.reasons))
    s.cooldown_until = _iso(now + timedelta(minutes=COOLDOWN_MINUTES))
    s.rung = to
    s.reasons = sorted(kinds[to]) if to > OBSERVE else []
    s.since = _iso(now)


def release(state: RungState, now: datetime) -> RungState:
    """Back to observe: pin the session to rung 1 and start a cooldown."""
    s = RungState(**vars(state))
    s.cooldown_kinds = sorted(set(state.reasons))
    s.cooldown_until = _iso(now + timedelta(minutes=COOLDOWN_MINUTES))
    s.rung, s.reasons, s.pinned, s.since = OBSERVE, [], True, _iso(now)
    return s


def function_for(old: int, new: int, mode: str) -> str:
    if new == STEP_UP:
        return "rung.stepup" if mode == MODE_ACTIVE else "rung.shadow_stepup"
    return "rung.flag" if new == FLAG else "rung.observe"


# --- shadow progress ------------------------------------------------------------------


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def progress_of(mode_row: Mapping[str, Any], sessions: int, unintended: int, now: datetime) -> dict:
    """Test-mode progress for one agent tool. ``unintended`` counts "Not
    needed" marks in the last UNINTENDED_WINDOW_DAYS days only; ``blocking``
    lists, in plain words, what still stops switching to On."""
    started = _parse(mode_row.get("shadow_started_at")) or now
    days = max(0, (now - started).days)
    complete = sessions >= SHADOW_MIN_SESSIONS and days >= SHADOW_MIN_DAYS and unintended == 0
    early = bool(mode_row.get("early_ended"))
    mode = mode_row.get("mode") or MODE_SHADOW
    blocking = []
    if not (complete or early):
        if unintended:
            blocking.append(f"{_plural(unintended, 'hold', 'holds')} marked not needed "
                            f"in the last {UNINTENDED_WINDOW_DAYS} days")
        if sessions < SHADOW_MIN_SESSIONS:
            blocking.append(f"{_plural(SHADOW_MIN_SESSIONS - sessions, 'more session', 'more sessions')} "
                            "in test mode")
        if days < SHADOW_MIN_DAYS:
            blocking.append(f"{_plural(SHADOW_MIN_DAYS - days, 'more day', 'more days')} of test mode")
    return {
        "harness": mode_row.get("harness"),
        "mode": mode,
        "sessions": sessions, "sessions_needed": SHADOW_MIN_SESSIONS,
        "days": days, "days_needed": SHADOW_MIN_DAYS,
        "unintended": unintended,
        "complete": complete, "early_ended": early,
        "can_activate": complete or early,
        "blocking": blocking,
        "note": SETTINGS_CHANGED_NOTE if mode_row.get("config_changed_at") and mode == MODE_ACTIVE else None,
        "stop_high": bool(mode_row.get("stop_high")),
        # Until a mode is chosen the credential rule follows its own default.
        "rule_default": None if mode_row.get("chosen_at") else CRED_DEFAULT_NOTE,
    }


async def cred_notice(db) -> bool:
    """The one-time upgrade line: raised by the upgrade, not dismissed, and
    the credential rule's default still in force (no agent tool seen yet, or
    one with no chosen mode). Read only."""
    row = await db.fetch_one("SELECT dismissed_at FROM rung_notices WHERE id = 'cred_default'")
    if not row or row["dismissed_at"]:
        return False
    rows = await db.fetch_all("SELECT chosen_at FROM rung_modes") or []
    return not rows or any(not r["chosen_at"] for r in rows)


async def dismiss_cred_notice(db) -> None:
    await db.execute("UPDATE rung_notices SET dismissed_at = datetime('now') WHERE id = 'cred_default' "
                     "AND dismissed_at IS NULL")


class ModeError(ValueError):
    """Active mode asked for before shadow is complete."""


async def set_mode(db, harness: str, mode: str, now: Optional[datetime] = None) -> dict:
    """Switch one harness. Off and back to shadow are always allowed;
    active needs a completed shadow period or an explicit early end.
    Choosing a mode clears a settings-changed note."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    if mode not in MODES:
        raise ModeError("Unknown mode")
    now = now or datetime.now(timezone.utc)
    repo = ResponseRungsRepository(db)
    prog = await shadow_progress(db, harness, now)
    # Choosing On again while On (to clear a settings-changed note) is not a switch.
    if mode == MODE_ACTIVE and prog["mode"] != MODE_ACTIVE and not prog["can_activate"]:
        raise ModeError("Test mode is not finished yet")
    old = prog["mode"]
    await repo.set_mode(harness, mode, _iso(now))
    if old != mode:
        await _audit(db, "rung.mode", harness, None, f"from={old} to={mode}")
        await _harness_event(db, harness, f"mode: {mode}")
    return await shadow_progress(db, harness, now)


async def _peek_row(db, harness: str, now: datetime) -> dict:
    """Stored mode row without writing; defaults when the harness is unseen
    or its config signature is stale (shadow would restart on next write)."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    row = await ResponseRungsRepository(db).mode_peek(harness)
    if row is None:
        return {"harness": harness, "mode": MODE_SHADOW, "shadow_started_at": _iso(now), "early_ended": 0}
    if row.get("config_sig") != config_signature():
        # What the next write makes of it: the clock restarts, the mode stays.
        return {**row, "shadow_started_at": _iso(now), "early_ended": 0,
                "config_changed_at": row.get("config_changed_at") or (
                    _iso(now) if row.get("mode") == MODE_ACTIVE else None)}
    return row


async def _mode_row(db, harness: str, now: datetime) -> dict:
    """The harness row (created on first sight). A scoring-settings change
    under On is recorded once in the audit log; the mode is kept."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    row = await ResponseRungsRepository(db).mode_row(harness, _iso(now), config_signature())
    if row.pop("_sig_changed", False) and row.get("mode") == MODE_ACTIVE:
        await _audit(db, "rung.settings_changed", harness, None, f"harness={harness} mode={row.get('mode')}")
    return row


async def end_shadow_early(db, harness: str, now: Optional[datetime] = None) -> dict:
    """Flag a low-volume harness as allowed to go active early. The caller
    (a later UI) shows what shadow would have stepped up before this."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    now = now or datetime.now(timezone.utc)
    repo = ResponseRungsRepository(db)
    await _mode_row(db, harness, now)  # row and signature first
    await repo.set_early_end(harness, True, _iso(now))
    return await shadow_progress(db, harness, now)


async def shadow_progress(db, harness: str, now: Optional[datetime] = None, read_only: bool = False) -> dict:
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    now = now or datetime.now(timezone.utc)
    repo = ResponseRungsRepository(db)
    if read_only:
        row = await _peek_row(db, harness, now)
    else:
        row = await _mode_row(db, harness, now)
    sessions, unintended = await repo.shadow_counts(
        harness, row["shadow_started_at"], bad_since=_iso(now - timedelta(days=UNINTENDED_WINDOW_DAYS)))
    out = progress_of(row, sessions, unintended, now)
    # Sequence-rule test events, app-launched and terminal sessions counted
    # apart. Shown to the person; switching to On stays their action.
    try:
        out["test_events"] = await repo.test_event_counts(harness, row["shadow_started_at"] or "")
    except Exception:  # noqa: BLE001 - no counts shown
        out["test_events"] = {"app": 0, "terminal": 0}
    return out


async def shadow_would_have(db, harness: str, now: Optional[datetime] = None, read_only: bool = False) -> dict:
    """What shadow would have stepped up so far (count and top reasons),
    for the early-end confirm."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    now = now or datetime.now(timezone.utc)
    if read_only:
        row = await _peek_row(db, harness, now)
    else:
        row = await _mode_row(db, harness, now)
    rows = await ResponseRungsRepository(db).shadow_stepups(harness, row["shadow_started_at"])
    tally: dict = {}
    for r in rows:
        for reason in json.loads(r.get("reasons_json") or "[]"):
            tally[reason] = tally.get(reason, 0) + 1
    top = sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    asks = sum(int(r.get("would_ask") or 0) for r in rows)
    return {"count": len(rows), "top_reasons": [{"signal": k, "sessions": v} for k, v in top],
            "would_need_approval": asks}


async def window_counts(db, days: int = 7, now: Optional[datetime] = None) -> dict:
    """Counts for the Automatic actions tile over the last `days` days:
    `would_have` (hold events recorded in test mode) and `taken` (hold
    events recorded in On mode), from response_holds. Read only."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    now = now or datetime.now(timezone.utc)
    since = _iso(now - timedelta(days=days))
    repo = ResponseRungsRepository(db)
    by_mode = await repo.holds_since(since)
    return {"would_have": by_mode.get(MODE_SHADOW, 0), "taken": by_mode.get(MODE_ACTIVE, 0), "window_days": days}


# --- gathering and recording ----------------------------------------------------------


async def _audit(db, function_name: str, harness: str, session_id: Optional[str], preview: str) -> None:
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository

    try:
        await CustomToolsRepository(db).log_tool_call_audit(
            TOOL_ID, function_name, "log_only", reason="Response rung", args_preview=preview[:500],
            runtime_kind=harness, session_id=session_id,
        )
    except Exception:  # noqa: BLE001 - the audit write must never break an evaluation
        logger.debug("response rung audit write failed", exc_info=True)


async def gather(db, session_id: str, task: Mapping[str, Any], result, now: datetime) -> Signals:
    from securevector.app.database.repositories.config_trust import ConfigTrustRepository
    from securevector.app.database.repositories.policy_decisions import PolicyDecisionsRepository

    moved = red = False
    checks = await ConfigTrustRepository(db).checks_for(task.get("id"), session_id)
    if checks:
        first, last = checks[0], checks[-1]
        moved = first["setup_hash"] != last["setup_hash"] and last["state"] in ("changed", "new")
        red = moved and any(c.get("severity") == "red" for c in last.get("diff") or [])
    since = _iso(now - timedelta(minutes=DENY_WINDOW_MIN))
    deny = await PolicyDecisionsRepository(db).recent_attempts_after_deny(session_id, task.get("id"), since)
    return Signals(result.band, result.score, result.computed_at, moved, red, deny)


# One evaluation per session at a time: the warm loop and the exit pass can
# reach the same session together, and each reads, steps and writes its row.
_SESSION_LOCKS: dict[str, list] = {}
_SESSION_LOCKS_GUARD = threading.Lock()   # evaluations run on several threads


async def _locked(session_id: str, fn, *args, **kwargs):
    """Run one read-step-write on a session's row, serialised per session."""
    with _SESSION_LOCKS_GUARD:
        entry = _SESSION_LOCKS.setdefault(session_id, [LoopSafeLock(), 0])
        entry[1] += 1
    try:
        async with entry[0]:
            return await fn(*args, **kwargs)
    finally:
        with _SESSION_LOCKS_GUARD:
            entry[1] -= 1
            if entry[1] == 0 and _SESSION_LOCKS.get(session_id) is entry:
                _SESSION_LOCKS.pop(session_id, None)


async def evaluate(db, session_id: str, *args, **kwargs) -> Optional[dict]:
    """Evaluate one session's rung, serialised per session. The stop switch
    runs after the lock is released: a stop closes the session's approvals,
    which takes the same lock."""
    row = await _locked(session_id, _evaluate, db, session_id, *args, **kwargs)
    result = kwargs.get("result") if "result" in kwargs else (args[1] if len(args) > 1 else None)
    if row is not None:
        from securevector.app.services import stop_switch

        await stop_switch.on_evaluated(db, session_id, result, row.get("harness"))
    return row


async def _evaluate(db, session_id: str, task: Optional[Mapping[str, Any]] = None, result=None,
                   now: Optional[datetime] = None, ended: Optional[bool] = None) -> Optional[dict]:
    """Compute and record this session's rung. Observe only: returns the
    stored row and applies nothing. Never raises for a missing session."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    if not session_id:
        return None
    now = now or datetime.now(timezone.utc)
    task = dict(task) if task else (await SessionDriftRepository(db).task_for_session(session_id) or {})
    if result is None:
        row = await SessionDriftRepository(db).get(session_id)
        if row is None:
            return None
        result = drift.result_from_row(row)
    repo = ResponseRungsRepository(db)
    harness = (task.get("executor_id") or await SessionDriftRepository(db).session_harness(session_id) or "")
    prev_row = await repo.get(session_id)
    if prev_row is not None:
        mode = prev_row["mode"]   # a session keeps the mode it started under
    elif harness:
        mode = (await _mode_row(db, harness, now))["mode"]
    else:
        mode = MODE_SHADOW
    prev = _state_of(prev_row)
    sig = await gather(db, session_id, task, result, now)
    new = step(prev, sig, now)
    ended = bool(task.get("ended_at")) if ended is None else ended
    await repo.upsert(session_id, task.get("id"), harness, mode, new, _iso(now), ended)
    if new.last_r3_at and not prev.last_r3_at:
        await repo.record_hold(session_id, harness, mode, "step_up", _iso(now))
    if new.rung != prev.rung or (prev_row is None and new.rung != OBSERVE):
        kinds = ",".join(new.reasons) or "none"
        await _audit(db, function_for(prev.rung, new.rung, mode), harness, session_id,
                     f"from={prev.rung} to={new.rung} mode={mode} signals={kinds}")
        await _task_event(db, task.get("id"), "rung", event_detail(new.rung, new.reasons, mode, sig.band))
    return await repo.get(session_id)


async def release_session(db, session_id: str, now: Optional[datetime] = None,
                          origin: str = "ui") -> Optional[dict]:
    """Back to observe for one session: pin it to rung 1, revoke the
    session's rung grants and cancel its pending rung requests. Shares the
    per-session lock with evaluate, so the two never interleave."""
    return await _locked(session_id, _release_session, db, session_id, now, origin)


async def _release_session(db, session_id: str, now: Optional[datetime], origin: str) -> Optional[dict]:
    from securevector.app.database.repositories.jit_access import JitAccessRepository
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    now = now or datetime.now(timezone.utc)
    repo = ResponseRungsRepository(db)
    row = await repo.get(session_id)
    if row is None:
        return None
    new = release(_state_of(row), now)
    await repo.upsert(session_id, row.get("task_id"), row["harness"], row["mode"], new, _iso(now),
                      bool(row.get("counted_at")), released=True)
    jit = JitAccessRepository(db)
    revoked = 0
    for gid in await repo.active_grant_ids(session_id):
        revoked += int(await jit.revoke_grant(gid))
    cancelled = await repo.cancel_pending(session_id)
    await _audit(db, "rung.release", row["harness"], session_id,
                 f"from={row['rung']} to={OBSERVE} mode={row['mode']} grants={revoked} requests={cancelled}")
    await _task_event(db, row.get("task_id"), "rung", "observe: released", origin=origin)
    return await repo.get(session_id)


async def set_feedback(db, session_id: str, feedback: Optional[str]) -> None:
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    await ResponseRungsRepository(db).set_feedback(session_id, feedback)
    if feedback == FEEDBACK_NOT_NEEDED:
        # "Not needed" also clears the session's sequence-rule arming.
        from securevector.app.services import call_rules

        await call_rules.clear_session(db, session_id)


# --- task events ----------------------------------------------------------------------

SIGNAL_WORDS = {SIG_DRIFT: "drift", SIG_CONFIG: "config change", SIG_DENY: "retry after deny"}


def event_detail(rung: int, reasons, mode: str, band: Optional[str] = None) -> str:
    """Short trail text: rung word and signal words. Never arguments or names."""
    words = []
    for r in reasons or []:
        w = SIGNAL_WORDS.get(r, "signal")
        if r == SIG_DRIFT and band:
            w = f"drift {band}"
        words.append(w)
    head = RUNG_WORDS.get(rung, "observe")
    if rung == STEP_UP and mode != MODE_ACTIVE:
        head += " (shadow)"
    return f"{head}: {', '.join(words)}" if words else head


async def _task_event(db, task_id: Optional[str], kind: str, detail: str, origin: str = "rung") -> None:
    if not task_id:
        return
    from securevector.app.terminals.store import TerminalStore

    try:
        await TerminalStore(db).add_event(task_id, kind=kind, origin=origin, detail=detail[:200])
    except Exception:  # noqa: BLE001 - the trail write never breaks an evaluation
        logger.debug("response rung task event failed", exc_info=True)


async def _harness_event(db, harness: str, detail: str) -> None:
    """A mode change lands on every running task of that harness."""
    try:
        rows = await db.fetch_all(
            "SELECT id FROM terminal_tasks WHERE executor_id = ? AND ended_at IS NULL LIMIT 50", (harness,)
        )
    except Exception:  # noqa: BLE001
        return
    for r in rows or []:
        await _task_event(db, r["id"], "rung", detail, origin="ui")


# --- step-up class (rung 3, active mode) ------------------------------------------------
#
# One definition, read by the Guard's per-call path (tool rows from
# /synced-overrides and the egress check) and by check_policy, so the two
# always answer alike. A call is in the class only when the Guard would
# allow it; a rung adds an approval and never turns a block into anything.

RUNG_SOURCE = "rung"
REQUESTS_PER_HOUR = 20
# Pending call-bound action holds one session may keep; at the cap its oldest
# one expires so a busy session cannot fill the shared queue for everyone.
SESSION_PENDING_ACTION_HOLDS = 8

# A step-up hold nobody decides is resolved as denied after this long. The
# Guard already denied the call when the hold began (it never waits on the
# request), so the deny stands for the agent; this closes the request, so a
# late approval cannot open it, and the next attempt files a fresh one.
# HOLD_LIMIT_S (imported above) is that limit, in seconds.


def hold_limit_reason(limit_s: int = HOLD_LIMIT_S) -> str:
    minutes = max(1, int(limit_s) // 60)
    return f"No decision within {minutes} minute{'s' if minutes != 1 else ''}"

KIND_SHELL = "shell"
KIND_NEW_TOOL = "new_tool"
KIND_PATH = "sensitive_path"
KIND_ENV = "sensitive_env"
KIND_HOST = "new_host"

SHELL_TOOLS = frozenset({
    "bash", "powershell", "shell", "exec", "exec_command", "execute", "run_command",
    "terminal", "run_terminal_cmd", "local_shell",
})


def _self_tool(name: str) -> bool:
    low = name.lower()
    return low.startswith(("sv.", "securevector:", "mcp__securevector__"))


def _ineligible(name: Any) -> bool:
    """Ids a rung never holds or files for: empty, the run-wide `*`, egress
    host ids and the app's own tools."""
    if not isinstance(name, str):
        return True
    low = name.strip().lower()
    return not low or "*" in low or low.startswith("egress:") or _self_tool(low)


def _name_forms(name: str) -> set:
    """The spellings that name one tool exactly: the full id, lower case,
    and for `mcp__s__t` also `s:t`. Never the bare `t`: a tool on another
    server with the same short name is a different tool."""
    low = name.strip().lower()
    forms = {low}
    if low.startswith("mcp__"):
        rest = low[5:]
        idx = rest.find("__")
        if idx > 0 and rest[idx + 2:]:
            forms.add(f"{rest[:idx]}:{rest[idx + 2:]}")
    return forms


def _dangerous(kind_list) -> tuple:
    return tuple(p for p, level, _d in kind_list if level == "dangerous")


def marker_patterns() -> dict:
    """The dangerous path fragments (lower case, home prefix dropped) and
    environment keys from the policy defaults. One list for the server and
    the Guard hook, which receives it in the step-up marker row."""
    from securevector.app.services.policy_defaults import ENV_VAR_PERMISSIONS, FILE_PATH_PERMISSIONS

    paths = []
    for pattern in _dangerous(FILE_PATH_PERMISSIONS):
        frag = pattern
        for prefix in ("~", "%USERPROFILE%", "%APPDATA%"):
            if frag.startswith(prefix):
                frag = frag[len(prefix):]
        if frag:
            paths.append(frag.lower())
    env = [k for k in _dangerous(ENV_VAR_PERMISSIONS) if "*" not in k]
    return {"paths": paths, "env_keys": env}


def _strings(value: Any, out: list, depth: int = 0) -> None:
    if depth > 8 or len(out) > 2000:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            out.append(str(k))
            _strings(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _strings(v, out, depth + 1)


def _input_text(tool_input: Any) -> str:
    """Every string in the input (keys included), one per line."""
    out: list = []
    _strings(tool_input, out)
    return "\n".join(out)[:65536]


def _path_hit(text: str, paths=None) -> bool:
    low = text.lower()
    return any(frag in low for frag in (paths if paths is not None else marker_patterns()["paths"]))


def _env_hit(text: str, keys=None) -> bool:
    import re

    keys = keys if keys is not None else marker_patterns()["env_keys"]
    return any(re.search(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?![A-Za-z0-9_])", text) for k in keys)


def step_up_kind(tool_name: Any, tool_input: Any = None, *, baseline_tools=None,
                 hosts=None, baseline_hosts=None) -> Optional[str]:
    """Why this call is in the step-up class, or None. Pure.

    By name: a shell or exec tool, or a tool the session's Drift baseline
    has not seen (only when a baseline exists). By arguments, when given: a
    dangerous path or environment key, or a host new for the folder."""
    if _ineligible(tool_name):
        return None
    forms = _name_forms(tool_name)
    if forms & SHELL_TOOLS:
        return KIND_SHELL
    if baseline_tools is not None:
        known = set()
        for t in baseline_tools:
            known |= _name_forms(str(t))
        if not forms & known:
            return KIND_NEW_TOOL
    text = _input_text(tool_input)
    if text and _path_hit(text):
        return KIND_PATH
    if text and _env_hit(text):
        return KIND_ENV
    if hosts and baseline_hosts is not None:
        seen = {str(h).lower() for h in baseline_hosts}
        if any(h and str(h).lower() not in seen for h in hosts):
            return KIND_HOST
    return None


async def _rung_view(db, session_id: Optional[str]) -> Optional[dict]:
    """The session's rung row and baseline when it is at rung 3, else None."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    if not session_id:
        return None
    try:
        row = await ResponseRungsRepository(db).get(session_id)
    except Exception:  # noqa: BLE001 - no rung table, no rung
        return None
    if not row or int(row.get("rung") or OBSERVE) != STEP_UP:
        return None
    drepo = SessionDriftRepository(db)
    task = await drepo.task_for_session(session_id) or {}
    harness = row.get("harness") or task.get("executor_id") or ""
    baseline = None
    if harness:
        per = await drift._harness_sessions(drepo, harness)
        baseline, _ = drift.choose_baseline(per, session_id=session_id, workspace=task.get("workspace"))
        # The step-up deny list compares with earlier sessions only once the
        # comparison is fully trusted (5 sessions and 200 calls).
        if drift.baseline_confidence(baseline) < 1.0:
            baseline = None
    return {"row": row, "applied": active_rung(row) == STEP_UP, "baseline": baseline}


def _verdict_allows(key: str, rows: list, session_id: Optional[str]) -> bool:
    """First-seen-wins over `key` then its bare suffix, as the hooks read."""
    by_id: dict = {}
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("tool_id"), str):
            continue
        if r.get("source") == MARKER_SOURCE:
            continue
        if r.get("source") == "jit_grant" and r.get("session_id") and r.get("session_id") != session_id:
            continue
        by_id.setdefault(r["tool_id"].lower(), r)
    run_row = by_id.get("*")
    if run_row and run_row.get("effect") != "allow":
        return False
    cands = [key] + ([key.split(":", 1)[1]] if ":" in key else [])
    for c in cands:
        hit = by_id.get(c)
        if hit:
            return hit.get("effect") == "allow"
    return True


async def step_up_rows(db, session_id: Optional[str], rows: list) -> list:
    """Tool rows for a session at active rung 3: one requestable deny per
    tool name in the step-up class that the rows in force would allow and
    that has no rung grant. Empty in shadow mode and for every other session."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    view = await _rung_view(db, session_id)
    if view is None or not view["applied"]:
        return []
    baseline = view["baseline"]
    names: set = set(SHELL_TOOLS)
    if baseline is not None:
        from securevector.app.server.routes import tool_permissions as tp
        from securevector.app.services.policy_check import _BUILTIN_TOOLS, tool_candidates

        names |= {n.lower() for n in _BUILTIN_TOOLS}
        names |= {str(k).lower() for k in (tp._get_registry() or {})}
        # Namespaced rule ids only: a bare id in the rows is the short alias
        # of a `server:tool` rule, and is held through its full form.
        names |= {str(r["tool_id"]).lower() for r in rows if isinstance(r, dict)
                  and isinstance(r.get("tool_id"), str) and ":" in r["tool_id"]
                  and r.get("source") != MARKER_SOURCE}
        for c in await SessionDriftRepository(db).session_calls(session_id, limit=5000):
            raw = str(c.get("function_name") or c.get("tool_id") or "")
            cands = tool_candidates(raw)
            names.add((cands[0] if cands else raw).lower())
    granted = await ResponseRungsRepository(db).granted_tools(session_id)
    out = []
    for key in sorted(n for n in names if n and n != "*"):
        if key in granted or _self_tool(key) or key.startswith("egress:"):
            continue
        kind = step_up_kind(key, baseline_tools=baseline.tools if baseline else None)
        if kind is None or not _verdict_allows(key, rows, session_id):
            continue
        out.append({
            "tool_id": key, "effect": "deny", "priority": 140, "policy_id": "_rung",
            "policy_name": "Response rung", "policy_version": 0, "org_name": "Local",
            "reason": "This session is at step-up: this call needs a human approval",
            "source": RUNG_SOURCE, "requestable": True, "session_id": session_id,
        })
    out.append(marker_row(session_id, baseline, granted))
    return out


# The id has a space, which no tool name normalises to, so no candidate
# ever matches it; the effect is not one any consumer maps to a verdict.
MARKER_ID = "rung step-up marker"
MARKER_SOURCE = "rung_marker"
MARKER_EFFECT = "marker"


def marker_row(session_id: str, baseline, granted) -> dict:
    """One row the Guard hook reads for per-call checks it can only make with
    the call in hand: dangerous paths and environment keys in the input, and
    a tool the baseline has not seen that no rule row names. It names no
    real tool, so a consumer that does not know it never matches it."""
    known = None
    if baseline is not None:
        forms: set = set()
        for t in baseline.tools:
            forms |= _name_forms(str(t))
        known = sorted(forms)
    return {
        "tool_id": MARKER_ID, "effect": MARKER_EFFECT, "priority": 0, "policy_id": "_rung",
        "policy_name": "Response rung", "policy_version": 0, "org_name": "Local",
        "reason": "This session is at step-up: this call needs a human approval",
        "source": MARKER_SOURCE, "session_id": session_id,
        "step_up": {**marker_patterns(), "known_tools": known, "granted": sorted(granted)},
    }


def find_marker(rows, session_id: Optional[str]) -> Optional[dict]:
    for r in rows or []:
        if isinstance(r, dict) and r.get("source") == MARKER_SOURCE and r.get("session_id") == session_id:
            return r
    return None


def marker_kind(tool_name: Any, tool_input: Any, marker: Optional[Mapping[str, Any]],
                matched_row: bool) -> Optional[str]:
    """The hook's marker check, for check_policy. Mirrors stepUpFromMarker in
    the Claude Code Guard's pre-tool-use hook; keep the two in step."""
    if not isinstance(marker, Mapping) or _ineligible(tool_name):
        return None
    sp = marker.get("step_up")
    if not isinstance(sp, Mapping):
        return None

    def strs(key):
        v = sp.get(key)
        return [x for x in v if isinstance(x, str) and x] if isinstance(v, list) else None

    forms = _name_forms(tool_name)
    granted = set()
    for g in strs("granted") or []:
        granted |= _name_forms(g)
    if forms & granted:
        return None
    text = _input_text(tool_input)
    if text and _path_hit(text, [p.lower() for p in strs("paths") or []]):
        return KIND_PATH
    if text and _env_hit(text, strs("env_keys") or []):
        return KIND_ENV
    known = strs("known_tools")
    if known is not None and not matched_row:
        known_forms = set()
        for k in known:
            known_forms |= _name_forms(k)
        if not forms & known_forms:
            return KIND_NEW_TOOL
    return None


def call_fingerprint(tool_id: Any, tool_input: Any) -> Optional[str]:
    """SHA-256 over the tool id and its normalized arguments: the identity of
    one exact call. JSON text and the parsed object give the same value."""
    if not tool_id:
        return None
    args = tool_input
    if isinstance(args, (bytes, bytearray)):
        args = args.decode("utf-8", "replace")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    try:
        norm = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        norm = str(args)
    blob = f"{str(tool_id).strip().lower()}\n{norm}".encode("utf-8", "replace")
    return hashlib.sha256(blob).hexdigest()


# Hold kind recorded on a request filed by the per-call step-up check; the
# named call rules record their own rule ids.
HELD_STEP_UP = "step_up"
CALL_PREVIEW_CHARS = 160


def call_preview(tool_input: Any) -> Optional[str]:
    """A short, secret-redacted preview of a held call's arguments, shown to
    the person approving it."""
    from securevector.app.utils.redaction import redact_secrets

    try:
        text = tool_input if isinstance(tool_input, str) else json.dumps(
            tool_input, sort_keys=True, ensure_ascii=False, default=str)
        text = redact_secrets(text or "", "outgoing")[0]
    except Exception:  # noqa: BLE001 - no preview rather than an unredacted one
        return None
    text = " ".join(str(text).split())
    if not text:
        return None
    return text if len(text) <= CALL_PREVIEW_CHARS else text[:CALL_PREVIEW_CHARS - 3] + "..."


async def once_grant_for(db, session_id: Optional[str], runtime_kind: Optional[str], tool_name: Any,
                         tool_input: Any, fingerprint: Optional[str] = None) -> Optional[dict]:
    """The unspent "Allow once" grant covering exactly this call in this
    session ({id, request_id, held_by, origin}), or None. `fingerprint`
    replaces the default call fingerprint (a terminal request's covers the
    working folder too). Errors read as None."""
    from securevector.app.database.repositories.jit_access import JitAccessRepository
    from securevector.app.services.policy_check import tool_candidates

    if not session_id or not tool_name:
        return None
    try:
        cands = tool_candidates(tool_name)
        key = (cands[0] if cands else str(tool_name)).lower()
        return await JitAccessRepository(db).once_grant(
            session_id, runtime_kind, key, fingerprint or call_fingerprint(key, tool_input))
    except Exception:  # noqa: BLE001 - no grant, the hold stands
        logger.debug("allow-once lookup failed", exc_info=True)
        return None


async def take_once(db, session_id: Optional[str], runtime_kind: Optional[str], tool_name: Any,
                    tool_input: Any, *, verified: bool, fired=None, spend: bool = True,
                    terminal_fingerprint: Optional[str] = None) -> bool:
    """True when an unspent "Allow once" grant covers exactly this call in
    this session and may be used now.

    - A verified session binding (the launched task's own hook token) uses
      grants of app-launched requests only.
    - An unverified session uses only a call-bound grant of a terminal
      request, matched by `terminal_fingerprint` (which covers the working
      folder). Standing grants never apply to it.
    - `fired`: the hold kinds that would hold this call right now. Every one
      of them must be among the kinds that filed the approved request, else
      the call is held as normal and the grant is left unspent.
    - With `spend` (the Guard's path, where the call then runs) the grant is
      used up atomically and a decision row is written; a check that only
      asks leaves it.
    Any error reads as no grant, so the call stays held."""
    from securevector.app.database.repositories.jit_access import JitAccessRepository

    from securevector.app.database.repositories.jit_access import ORIGIN_TERMINAL

    if verified:
        grant = await once_grant_for(db, session_id, runtime_kind, tool_name, tool_input)
        if grant and grant.get("origin") == ORIGIN_TERMINAL:
            return False
    elif terminal_fingerprint:
        grant = await once_grant_for(db, session_id, runtime_kind, tool_name, tool_input,
                                     fingerprint=terminal_fingerprint)
        if grant and grant.get("origin") != ORIGIN_TERMINAL:
            return False
    else:
        return False
    if not grant:
        return False
    if fired is not None:
        allowed = {k for k in str(grant.get("held_by") or "").split(",") if k}
        if not set(fired) <= allowed:
            return False
    if not spend:
        return True
    try:
        if not await JitAccessRepository(db).spend_once_grant(grant["id"]):
            return False
    except Exception:  # noqa: BLE001 - not spent, the hold stands
        logger.debug("allow-once spend failed", exc_info=True)
        return False
    try:
        from securevector.app.services import decisions

        await decisions.audit(db, "once_used", session_id=session_id, tool_id=str(tool_name)[:200],
                              request_id=grant.get("request_id"), by="Guard",
                              harness=runtime_kind, reason="An allow once approval was used by its call")
    except Exception:  # noqa: BLE001 - the audit is best effort
        logger.debug("allow-once audit failed", exc_info=True)
    return True


async def holds_now(db, tool_name: str, tool_input: Any, runtime_kind: Optional[str],
                    session_id: Optional[str], hosts=(), *, verified: bool,
                    rung_check: bool, rule_check: bool, terminal: bool = False) -> set:
    """The hold kinds that would hold this call right now, written nowhere:
    the named call rules that fire (On mode, verified session) and the
    step-up check. Used to decide whether an "Allow once" still covers it."""
    from securevector.app.services import call_rules

    fired: set = set()
    if rule_check:
        fired |= set(await call_rules.held_rules(db, tool_name, runtime_kind, session_id,
                                                 tool_input, verified=verified, terminal=terminal))
    if rung_check and await check_call(db, tool_name, tool_input, runtime_kind, session_id,
                                       hosts, file=False):
        fired.add(HELD_STEP_UP)
    return fired


async def _join_request(db, dup: dict, fingerprint: Optional[str], held_by: Optional[str]) -> dict:
    """A retry joined into a pending request. A call with other arguments (or
    one the server did not see) unbinds the request from one call, so
    "Allow once" is no longer offered for it; new hold kinds are added."""
    updates, params = [], []
    if dup.get("call_fingerprint") and fingerprint != dup.get("call_fingerprint"):
        updates.append("call_fingerprint = NULL, call_preview = NULL")
        dup["call_fingerprint"] = dup["call_preview"] = None
    kinds = [k for k in str(dup.get("held_by") or "").split(",") if k]
    extra = [k for k in str(held_by or "").split(",") if k and k not in kinds]
    if extra:
        dup["held_by"] = ",".join(kinds + extra)
        updates.append("held_by = ?")
        params.append(dup["held_by"])
    if updates:
        await db.execute(
            f"UPDATE jit_access_requests SET {', '.join(updates)} WHERE id = ? AND status = 'pending'",
            tuple(params) + (dup["id"],),
        )
    return dup


async def file_request(db, tool_id: str, function_name: Optional[str], runtime_kind: Optional[str],
                       session_id: str, justification: str = "Session at step-up",
                       call_fingerprint: Optional[str] = None, call_preview: Optional[str] = None,
                       held_by: Optional[str] = None, bind_call: bool = False,
                       origin: Optional[str] = None) -> Optional[dict]:
    """File one rung approval request, deduped per tool, runtime and session.
    Past 20 in an hour for one session, new asks collapse into the pending
    request (None when there is none). `call_fingerprint` and `call_preview`
    are set by paths that hold the call with its arguments in hand; they
    bind the request to that one call for "Allow once". A joined retry with
    other arguments unbinds it. `held_by` names the hold kinds that filed it.
    `origin="terminal"` (a session the app did not launch) files one
    request per exact call from the terminal pool and its own limits."""
    if _ineligible(tool_id) or not session_id:
        return None
    from securevector.app.database.repositories.jit_access import ORIGIN_TERMINAL

    if origin == ORIGIN_TERMINAL:
        from securevector.app.services import terminal_holds

        return await terminal_holds.file_in_pool(
            db, tool_id, function_name, runtime_kind, session_id, justification=justification,
            call_fingerprint=call_fingerprint, call_preview=call_preview, held_by=held_by)
    # Count and file as one step (evaluations run on several threads).
    async with _FILE_LOCK:
        return await _file_rung_request(db, tool_id, function_name, runtime_kind, session_id, justification,
                                        call_fingerprint, call_preview, held_by, bind_call)


_FILE_LOCK = LoopSafeLock()


async def _file_rung_request(db, tool_id, function_name, runtime_kind, session_id, justification,
                             call_fingerprint, call_preview, held_by, bind_call) -> Optional[dict]:
    from securevector.app.database.repositories.jit_access import JitAccessRepository
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    await expire_holds(db, session_id=session_id)
    repo = ResponseRungsRepository(db)
    jit = JitAccessRepository(db)
    if bind_call and call_fingerprint:
        # One pending request per distinct call: a retry of the same call
        # finds its own request; another call never unbinds it.
        dup = await db.fetch_one(
            "SELECT * FROM jit_access_requests WHERE status = 'pending' AND rule_source = 'rung' "
            "AND tool_id = ? AND COALESCE(runtime_kind,'') = COALESCE(?,'') AND session_id = ? "
            "AND call_fingerprint = ?",
            (tool_id, runtime_kind, session_id, call_fingerprint),
        )
        if dup:
            return dict(dup)
    else:
        dup = await db.fetch_one(
            "SELECT * FROM jit_access_requests WHERE status = 'pending' AND rule_source = 'rung' "
            "AND tool_id = ? AND COALESCE(runtime_kind,'') = COALESCE(?,'') AND session_id = ?",
            (tool_id, runtime_kind, session_id),
        )
        if dup:
            return await _join_request(db, dict(dup), call_fingerprint, held_by)
    if await repo.requests_in_last_hour(session_id) >= REQUESTS_PER_HOUR:
        return await repo.latest_pending(session_id)
    if bind_call and held_by:
        await _make_room_for_session(db, session_id)
    return await jit.create_request(tool_id=tool_id, rule_source=RUNG_SOURCE, function_name=function_name,
                                    runtime_kind=runtime_kind, session_id=session_id,
                                    justification=justification, call_fingerprint=call_fingerprint,
                                    call_preview=call_preview if call_fingerprint else None,
                                    held_by=held_by, per_call=bind_call)


async def _make_room_for_session(db, session_id: str) -> None:
    """Expire the session's oldest pending call-bound holds so it keeps at
    most ``SESSION_PENDING_ACTION_HOLDS - 1`` before a new one is filed."""
    try:
        rows = await db.fetch_all(
            "SELECT id FROM jit_access_requests WHERE status = 'pending' AND rule_source = 'rung' "
            "AND session_id = ? AND call_fingerprint IS NOT NULL AND COALESCE(origin,'') != 'terminal' "
            "ORDER BY requested_at, rowid LIMIT 500",
            (session_id,),
        ) or []
    except Exception:  # noqa: BLE001 - no request table, nothing to expire
        return
    extra = len(rows) - (SESSION_PENDING_ACTION_HOLDS - 1)
    for r in list(rows)[:max(0, extra)]:
        await db.execute(
            "UPDATE jit_access_requests SET status = 'expired', decided_at = CURRENT_TIMESTAMP, "
            "decided_by = 'session_limit', deny_reason = ? WHERE id = ? AND status = 'pending'",
            ("Replaced by a newer request from the same session.", dict(r)["id"]),
        )


async def expire_holds(db, now: Optional[datetime] = None, limit_s: int = HOLD_LIMIT_S,
                       session_id: Optional[str] = None) -> int:
    """Resolve rung requests pending longer than the hold limit as denied,
    with one audit row each. The `status = 'pending'` predicate makes the
    update race-safe against an approval landing at the same moment."""
    from securevector.app.services import decisions

    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(seconds=int(limit_s))).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    sql = ("SELECT * FROM jit_access_requests WHERE rule_source = 'rung' AND status = 'pending' "
           "AND requested_at <= ?")
    args: tuple = (cutoff,)
    if session_id:
        sql += " AND session_id = ?"
        args += (session_id,)
    try:
        rows = await db.fetch_all(sql + " LIMIT 200", args)
    except Exception:  # noqa: BLE001 - no request table, nothing held
        return 0
    reason = hold_limit_reason(limit_s)
    done = 0
    for r in rows or []:
        req = dict(r)
        cur = await db.execute(
            "UPDATE jit_access_requests SET status = 'denied', decided_at = CURRENT_TIMESTAMP, "
            "decided_by = 'timeout', deny_reason = ? WHERE id = ? AND status = 'pending'",
            (reason, req["id"]),
        )
        if getattr(cur, "rowcount", 0) == 0:
            continue
        done += 1
        await decisions.audit_request(db, "timeout_deny", req, by=decisions.BY_TIMEOUT, reason=reason)
        task_id = await decisions._task_id(db, req.get("session_id"))
        await _task_event(db, task_id, "rung", f"denied: {reason.lower()}", origin="rung")
    return done


async def holds_tool(db, session_id: Optional[str], tool_id: str) -> bool:
    """True when this session is at active rung 3 and `tool_id` is one a
    rung may hold. The Guard decides per call with the input in hand (the
    server sees only the id), so any eligible id is accepted here: a request
    only asks, and its grant only lifts this session's rung hold on it."""
    if _ineligible(tool_id):
        return False
    view = await _rung_view(db, session_id)
    return view is not None and view["applied"]


async def check_call(db, tool_name: str, tool_input: Any, runtime_kind: Optional[str],
                     session_id: Optional[str], hosts=(), *, file: bool = False) -> Optional[str]:
    """Per-call step-up for a call the Guard allows and that can reach the
    network, the one place hooks send arguments. Returns the class kind
    when active mode holds the call for approval, else None. In shadow mode
    it only counts the call; `file` files the request (the Guard path, not
    check_policy)."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.services.policy_check import tool_candidates

    view = await _rung_view(db, session_id)
    if view is None:
        return None
    b = view["baseline"]
    kind = step_up_kind(tool_name, tool_input, baseline_tools=b.tools if b else None,
                        hosts=list(hosts or ()), baseline_hosts=b.hosts if b else None)
    if kind is None:
        return None
    repo = ResponseRungsRepository(db)
    if not view["applied"]:
        # Name-level kinds are counted once, at the call's audit row.
        if file and kind in (KIND_PATH, KIND_ENV, KIND_HOST):
            await repo.add_would_ask(session_id)
        return None
    cands = tool_candidates(tool_name)
    key = (cands[0] if cands else tool_name).lower()
    if key in await repo.granted_tools(session_id):
        return None
    if file:
        await file_request(db, key, tool_name, runtime_kind, session_id,
                           call_fingerprint=call_fingerprint(key, tool_input),
                           call_preview=call_preview(tool_input), held_by=HELD_STEP_UP)
    return kind


async def note_call(db, tool_name: Optional[str], session_id: Optional[str], action: Optional[str],
                    args_preview: Optional[str] = None) -> None:
    """Shadow mode: count an allowed call active mode would have held."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    if not tool_name or not session_id or action != "allow":
        return
    try:
        view = await _rung_view(db, session_id)
        if view is None or view["applied"]:
            return
        b = view["baseline"]
        if step_up_kind(tool_name, args_preview or None, baseline_tools=b.tools if b else None) is not None:
            await ResponseRungsRepository(db).add_would_ask(session_id)
    except Exception:  # noqa: BLE001 - counting never breaks the audit write
        logger.debug("shadow step-up count failed", exc_info=True)


def active_rung(row: Optional[Mapping[str, Any]]) -> int:
    """The rung that may change anything: only in active mode, else observe."""
    if not row or row.get("mode") != MODE_ACTIVE:
        return OBSERVE
    return int(row.get("rung") or OBSERVE)


def _state_of(row: Optional[Mapping[str, Any]]) -> RungState:
    if not row:
        return RungState()
    return RungState(
        rung=int(row["rung"]), reasons=json.loads(row.get("reasons_json") or "[]"), since=row.get("since") or "",
        last_drift_at=row.get("last_drift_at") or "", streak_watch=int(row.get("streak_watch") or 0),
        streak_high=int(row.get("streak_high") or 0), last_r2_at=row.get("last_r2_at") or "",
        last_r3_at=row.get("last_r3_at") or "", cooldown_until=row.get("cooldown_until") or "",
        cooldown_kinds=json.loads(row.get("cooldown_kinds") or "[]"), pinned=bool(row.get("pinned")),
        peak_rung=int(row.get("peak_rung") or OBSERVE),
    )


def payload(row: Optional[Mapping[str, Any]]) -> dict:
    """The per-task route body: rung word, mode and reasons by signal id."""
    if not row:
        return {"rung": OBSERVE, "word": RUNG_WORDS[OBSERVE], "mode": MODE_SHADOW, "reasons": [], "since": None,
                "pinned": False, "applied": False, "feedback": None}
    mode = row.get("mode") or MODE_SHADOW
    return {
        "rung": int(row["rung"]), "word": RUNG_WORDS.get(int(row["rung"]), "observe"), "mode": mode,
        "reasons": json.loads(row.get("reasons_json") or "[]"), "since": row.get("since"),
        "pinned": bool(row.get("pinned")), "applied": active_rung(row) == STEP_UP,
        "peak_rung": int(row.get("peak_rung") or OBSERVE), "feedback": row.get("feedback"),
        "last_eval_at": row.get("last_eval_at"),
        "would_ask": int(row.get("would_ask") or 0),
    }


# --- closing approvals when a session stops ---------------------------------------------

CLOSED_BY = "not_needed"
CLOSE_REASONS = {"ended": "Session ended", "archived": "Session removed", "stopped": "Session stopped"}


async def close_pending_for_task(db, task: Optional[Mapping[str, Any]], *, reason: str,
                                 extra_session_ids=()) -> int:
    """Close every approval still waiting for a task's session: step-up
    holds and ordinary requests alike move to expired with decided_by
    not_needed and one audit row each, so nothing can be approved for a
    session that no longer runs. Returns the count. Never raises."""
    try:
        from securevector.app.services import call_rules

        task = task or {}
        sids = [s for s in [task.get("session_id"), *list(extra_session_ids or ())] if s]
        done = 0
        for sid in dict.fromkeys(sids):
            done += await _locked(sid, _close_pending, db, sid, task, reason)
            await call_rules.clear_session(db, sid)   # the session ended: its arming ends too
        return done
    except Exception:  # noqa: BLE001 - closing is best effort, the exit path goes on
        logger.debug("closing pending approvals failed", exc_info=True)
        return 0


async def _close_pending(db, session_id: str, task: Mapping[str, Any], reason: str) -> int:
    from securevector.app.services import decisions

    try:
        rows = await db.fetch_all(
            "SELECT * FROM jit_access_requests WHERE status = 'pending' AND session_id = ? LIMIT 500",
            (session_id,),
        )
    except Exception:  # noqa: BLE001 - no request table, nothing waiting
        return 0
    text = CLOSE_REASONS.get(reason, "No longer needed")
    done = 0
    for r in rows or []:
        req = dict(r)
        cur = await db.execute(
            "UPDATE jit_access_requests SET status = 'expired', decided_at = CURRENT_TIMESTAMP, "
            "decided_by = ?, deny_reason = ? WHERE id = ? AND status = 'pending'",
            (CLOSED_BY, text, req["id"]),
        )
        if getattr(cur, "rowcount", 0) == 0:
            continue   # decided at the same moment; that decision stands
        done += 1
        klass = "hold" if req.get("rule_source") == RUNG_SOURCE else "jit"
        await decisions.audit(db, FEEDBACK_NOT_NEEDED, session_id=session_id, task_id=task.get("id"),
                              klass=klass, tool_id=req.get("tool_id"), request_id=req["id"],
                              by=f"session {reason}", harness=task.get("executor_id") or req.get("runtime_kind"),
                              reason=text)
    return done
