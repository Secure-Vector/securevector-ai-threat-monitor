"""The action decision runs off the event loop with a deadline
(routes/egress.py ``_decide_in_time``).

- A decision that does not finish in 250 ms is answered with the
  unreadable-command hold, reason "SecureVector could not read this command
  in time.", and audited as such.
- While a slow decision runs, other requests are answered normally: the
  event loop is not blocked.
- Overrunning decisions do not pile up threads: when every decision slot is
  busy, a new call gets the same hold at once.
"""

import asyncio
import threading
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar

RT = "claude-code"
SLOW = "sleep-forever-marker"
IN_TIME = "SecureVector could not read this command in time."

# These test the route's time limits themselves: the limits stay as shipped.
pytestmark = pytest.mark.fixed_route_time


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "deadline.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    yield conn
    await egress_routes._drain_side()      # hold rows queued on the side loop are written first
    await conn.disconnect()


@pytest.fixture
def slow_decide(monkeypatch):
    """``decide`` that blocks for any command containing SLOW until released."""
    release = threading.Event()
    real = ar.decide

    def decide(tool, tool_input, **kw):
        if SLOW in str(tool_input):
            release.wait(5)
        return real(tool, tool_input, **kw)

    monkeypatch.setattr(ar, "decide", decide)
    yield release
    release.set()
    time.sleep(0.05)


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _call(command, session_id=None):
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name="Bash", tool_input={"command": command}, runtime_kind=RT, session_id=session_id,
        cwd="/Users/me/proj"), _http())


@pytest.mark.asyncio
async def test_slow_decision_is_answered_with_the_in_time_hold(db, slow_decide):
    t = time.perf_counter()
    out = await _call("echo " + SLOW)
    elapsed = time.perf_counter() - t
    assert elapsed < 0.35, elapsed
    assert out["action"] == "block"
    assert out["decision"] == "hold"
    assert out["rule_id"] == ar.R_UNREADABLE
    assert IN_TIME in out["reason"]
    # The row of a hold answered at the deadline is written off the event loop.
    for _ in range(50):
        rows = await db.fetch_all("SELECT * FROM tool_call_audit ORDER BY seq") or []
        if any(ar.R_UNREADABLE in (r["reason"] or "") and IN_TIME in (r["reason"] or "") for r in rows):
            break
        await asyncio.sleep(0.05)
    assert any(ar.R_UNREADABLE in (r["reason"] or "") and IN_TIME in (r["reason"] or "") for r in rows)


@pytest.mark.asyncio
async def test_other_requests_are_answered_while_a_decision_overruns(db, slow_decide):
    async def fast():
        # Another session: calls of one session (or of no session) are judged in order.
        await asyncio.sleep(0.05)
        t = time.perf_counter()
        out = await _call("cat ~/.ssh/id_rsa", session_id="sess-fast-0001")
        return out, time.perf_counter() - t

    slow_out, (fast_out, fast_elapsed) = await asyncio.gather(_call("echo " + SLOW), fast())
    assert slow_out["rule_id"] == ar.R_UNREADABLE
    assert fast_out["decision"] == "stop" and fast_out["rule_id"] == ar.R_KEY_READ
    assert fast_elapsed < 0.2, fast_elapsed
    ok = await _call("ls -la", session_id="sess-fast-0001")
    assert ok["action"] == "allow"


@pytest.mark.asyncio
async def test_full_decision_slots_answer_the_hold_at_once(db, slow_decide):
    cap = egress_routes._DECIDE_SLOTS_MAX
    # Separate sessions (calls of one session are judged one at a time).
    outs = await asyncio.gather(*[_call(f"echo {SLOW} {i}", session_id=f"sess-slot-{i}") for i in range(cap)])
    assert all(o["rule_id"] == ar.R_UNREADABLE for o in outs)
    # Every slot is still taken by an overrunning decision (or the workers
    # are): the call is answered with the hold within the route budget.
    t = time.perf_counter()
    out = await _call("ls -la", session_id="sess-slot-new")
    assert time.perf_counter() - t < 0.38
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    assert IN_TIME in out["reason"]
    # Released: the slots free up and calls are judged again.
    slow_decide.set()
    for _ in range(100):
        if egress_routes._decide_slots_free() == cap and \
                egress_routes._EVAL_LOOPS.free() == egress_routes._EVAL_LOOPS._size:
            break
        await asyncio.sleep(0.02)
    out = await _call("ls -la", session_id="sess-slot-new")
    assert out["action"] == "allow"
