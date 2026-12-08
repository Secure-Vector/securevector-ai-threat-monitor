"""The evaluate route never runs request work on the event loop, and a late
evaluation changes nothing (routes/egress.py).

- Stage audit: each stage of the evaluation is made to block for 1 s in
  turn. A small call from another session sent 0.1 s later is answered
  correctly in under 0.35 s (a stage that fails this runs on the event
  loop). The blocked call is answered with the hold at the deadline when
  the stage is before the commit, and after the commit's own cap when the
  commit (which includes the sequence-rule note) had started.
- Compute, then commit: when the deadline passes before the evaluation
  commits, the only effects are the hold answer and one audit row. An
  approved "Allow once" stays unspent, and the same call sent again (fast)
  is let through once by it.
"""

import asyncio
import threading
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.database.repositories import custom_tools
from securevector.app.database.repositories.jit_access import JitAccessRepository
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar
from securevector.app.services import call_rules, policy_check, response_rungs

RT = "claude-code"
HELD_CALL = {"command": "rm -rf /opt/app"}

# These test the route's time limits themselves: the limits stay as shipped.
pytestmark = pytest.mark.fixed_route_time


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "stages.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    yield conn
    await asyncio.sleep(1.2)  # let any stage still sleeping in a worker finish
    await egress_routes._drain_side()      # hold rows queued on the side loop are written first
    await conn.disconnect()


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _call(tool_input, session_id, tool="Bash"):
    t = time.perf_counter()
    out = await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name=tool, tool_input=tool_input, runtime_kind=RT, session_id=session_id,
        cwd="/Users/me/proj"), _http())
    return out, time.perf_counter() - t


def _one_shot_block(monkeypatch, owner, name, seconds=1.0):
    """Replace ``owner.name`` so its first call blocks the calling thread
    (time.sleep, not await) for ``seconds``; later calls run normally."""
    real = getattr(owner, name)
    fired = threading.Event()

    if asyncio.iscoroutinefunction(real):
        async def blocking(*a, **k):
            if not fired.is_set():
                fired.set()
                time.sleep(seconds)
            return await real(*a, **k)
    else:
        def blocking(*a, **k):
            if not fired.is_set():
                fired.set()
                time.sleep(seconds)
            return real(*a, **k)
    monkeypatch.setattr(owner, name, blocking)
    return fired


async def _verified(monkeypatch):
    async def binding(http_request, session_id):
        return (session_id, True) if session_id else (None, False)
    monkeypatch.setattr(egress_routes, "_session_binding", binding)


# (stage owner, attribute, first call, needs a verified session)
# Phase: "compute" stages are answered with the hold at the deadline;
# "commit" stages (including the sequence-rule note) started before it, so
# the route waits for the commit up to its own cap, then answers the hold.
STAGES = [
    ("action_rules.decide", ar, "decide", {"command": "ls -la"}, False, "compute"),
    ("_evaluate_egress", egress_routes, "_evaluate_egress", {"command": "ls -la"}, False, "compute"),
    ("preflight", policy_check, "consume_for_call", {"command": "ls -la"}, False, "commit"),
    ("after_evaluate", call_rules, "after_evaluate", {"command": "ls -la"}, False, "commit"),
    ("_read_info", call_rules, "_read_info", {"command": "cat .env"}, False, "commit"),
    ("call fingerprint", response_rungs, "call_fingerprint", HELD_CALL, True, "commit"),
    ("take_once", response_rungs, "take_once", HELD_CALL, True, "commit"),
    ("audit write", custom_tools.CustomToolsRepository, "log_tool_call_audit", HELD_CALL, False, "commit"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("label, owner, name, first, verified, phase", STAGES, ids=[s[0] for s in STAGES])
async def test_a_blocking_stage_never_holds_the_event_loop(db, monkeypatch, label, owner, name, first, verified,
                                                           phase):
    if verified:
        await _verified(monkeypatch)
    await _call({"command": "ls"}, "sess-warm-0001")
    fired = _one_shot_block(monkeypatch, owner, name)

    async def second():
        await asyncio.sleep(0.1)
        return await _call({"command": "cat ~/.ssh/id_rsa"}, "sess-other-0001")

    (out1, t1), (out2, t2) = await asyncio.gather(_call(first, "sess-slow-0001"), second())
    assert fired.is_set(), f"{label} was not reached"
    assert out1["action"] == "block" and out1["decision"] == "hold", (label, out1.get("rule_id"))
    assert t1 < 0.38, (label, round(t1, 3))
    assert out2["decision"] == "stop" and out2["rule_id"] == ar.R_KEY_READ, (label, out2.get("rule_id"))
    assert t2 < 0.35, (label, round(t2, 3))


@pytest.mark.asyncio
async def test_a_late_evaluation_spends_nothing_and_writes_one_row(db, monkeypatch):
    await _verified(monkeypatch)
    sid = "sess-once-0001"
    out, _ = await _call(HELD_CALL, sid)
    assert out["decision"] == "hold" and out["request_filed"] is True
    jit = JitAccessRepository(db)
    req = (await jit.list_requests(status="pending"))[0]
    await jit.approve_request(req["id"], "once")
    assert await response_rungs.once_grant_for(db, sid, RT, "Bash", HELD_CALL)
    rows_before = len(await db.fetch_all("SELECT * FROM tool_call_audit") or [])

    # A stage after the action check runs past the deadline.
    _one_shot_block(monkeypatch, egress_routes, "evaluate_tool_call", seconds=0.6)
    out, elapsed = await _call(HELD_CALL, sid)
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    assert elapsed < 0.35
    await asyncio.sleep(0.9)  # the late work has finished by now

    assert await response_rungs.once_grant_for(db, sid, RT, "Bash", HELD_CALL), "approval was spent"
    rows = await db.fetch_all("SELECT action, reason FROM tool_call_audit") or []
    assert len(rows) == rows_before + 1, [dict(r) for r in rows[rows_before:]]
    assert ar.R_UNREADABLE in rows[-1]["reason"]

    # The same call again, fast: the approval lets it through once.
    out, _ = await _call(HELD_CALL, sid)
    assert out["action"] == "allow", out.get("rule_id")
    out, _ = await _call(HELD_CALL, sid)
    assert out["action"] == "block"
