"""Parallel calls of one session queue for their turn (routes/egress.py).

Agents run tools in parallel. Calls of one session are judged one at a
time, in arrival order, and the extra ones wait for their turn inside the
call's own deadline instead of being held. A session uses one worker at a
time, so a session with many queued calls cannot take the workers other
sessions need. At most 32 calls of one session wait; beyond that the call
gets the hold at once.
"""

import asyncio
import json
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar
from securevector.app.services import call_rules as cr

RT = "claude-code"
SMALL = ["ls -la", "git status", "cat README.md", "git diff --stat", "npm test", "pytest -q", "echo hi",
         "git log --oneline -5", "mkdir -p build", "pwd"]


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "queue.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    cr._reset_memory()
    yield conn
    await asyncio.sleep(1.2)               # a decision a test made slow finishes in its worker
    await egress_routes._drain_side()      # hold rows queued on the side loop are written first
    await conn.disconnect()


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _call(command, session_id):
    t = time.perf_counter()
    out = await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name="Bash", tool_input={"command": command}, runtime_kind=RT, session_id=session_id,
        cwd="/Users/me/proj"), _http())
    return out, time.perf_counter() - t


async def _best_of_three(make):
    """The run with the fewest held calls of three (idle machine)."""
    best = None
    for k in range(3):
        outs = await make(k)
        held = sum(1 for o, _t in outs if o["action"] != "allow")
        if best is None or held < best[0]:
            best = (held, outs)
        if held == 0:
            break
        await asyncio.sleep(0.3)
    return best


@pytest.mark.asyncio
@pytest.mark.parametrize("n", [10, 20, 30])
async def test_parallel_small_calls_of_one_session_are_all_answered(db, n):
    await _call("ls", "sess-warm-0001")

    async def run(k):
        sid = f"sess-par-{n}-{k}"
        return await asyncio.gather(*[_call(SMALL[i % len(SMALL)] + f" #{i}", sid) for i in range(n)])

    held, outs = await _best_of_three(run)
    assert held == 0, [(o.get("rule_id"), round(t, 3)) for o, t in outs if o["action"] != "allow"]
    assert max(t for _o, t in outs) < 0.35


@pytest.mark.usefixtures("route_time_for_this_machine")
@pytest.mark.asyncio
async def test_ten_sessions_with_five_parallel_calls_each_are_all_answered(db):
    await _call("ls", "sess-warm-0002")

    async def run(k):
        return await asyncio.gather(*[_call(SMALL[i % len(SMALL)] + f" #{i}", f"sess-many-{k}-{s}")
                                      for s in range(10) for i in range(5)])

    held, outs = await _best_of_three(run)
    assert held == 0, [o.get("rule_id") for o, _t in outs if o["action"] != "allow"]


@pytest.mark.asyncio
async def test_a_slow_session_does_not_hold_up_another(db, monkeypatch):
    real = ar.decide

    def slow(tool, tool_input, **kw):
        if "slow-marker" in json.dumps(tool_input):
            time.sleep(1.0)
        return real(tool, tool_input, **kw)
    monkeypatch.setattr(ar, "decide", slow)
    await _call("ls", "sess-warm-0003")

    async def b_later():
        await asyncio.sleep(0.1)
        return await asyncio.gather(*[_call("cat ~/.ssh/id_rsa" if i == 0 else SMALL[i] + f" #{i}", "sess-b-0002")
                                      for i in range(10)])

    results = await asyncio.gather(*[_call(f"echo slow-marker {i}", "sess-a-0002") for i in range(4)], b_later())
    b_outs = results[4]
    assert b_outs[0][0]["decision"] == "stop" and b_outs[0][0]["rule_id"] == ar.R_KEY_READ
    assert all(o["action"] == "allow" for o, _t in b_outs[1:]), [o.get("rule_id") for o, _t in b_outs[1:]]
    assert max(t for _o, t in b_outs) < 0.35, [round(t, 3) for _o, t in b_outs]


@pytest.mark.asyncio
async def test_made_up_session_ids_cannot_take_every_worker(db, monkeypatch):
    # Sessions first seen moments ago share half of the workers; a session
    # seen before keeps the other half.
    monkeypatch.setattr(egress_routes, "_NEW_SESSION_S", 0.2, raising=False)
    real = ar.decide

    def slow(tool, tool_input, **kw):
        if "slow-marker" in json.dumps(tool_input):
            time.sleep(1.0)
        return real(tool, tool_input, **kw)
    monkeypatch.setattr(ar, "decide", slow)
    await _call("ls", "sess-known-0001")
    await asyncio.sleep(0.3)                         # now an established session
    flood = [asyncio.ensure_future(_call(f"echo slow-marker {i}", f"sess-random-{i:04d}")) for i in range(40)]
    await asyncio.sleep(0.05)
    out, elapsed = await _call("cat ~/.ssh/id_rsa", "sess-known-0001")
    assert out["decision"] == "stop" and out["rule_id"] == ar.R_KEY_READ
    assert elapsed < 0.35, round(elapsed, 3)
    await asyncio.gather(*flood)


@pytest.mark.asyncio
async def test_a_new_session_is_served_normally_when_the_new_half_is_free(db, monkeypatch):
    out, _ = await _call("cat ~/.ssh/id_rsa", "sess-brand-new-0001")
    assert out["decision"] == "stop" and out["rule_id"] == ar.R_KEY_READ
    out, _ = await _call("ls -la", "sess-brand-new-0002")
    assert out["action"] == "allow"


@pytest.mark.fixed_route_time
@pytest.mark.asyncio
async def test_calls_past_the_queue_limit_are_held_at_once(db, monkeypatch):
    real = ar.decide

    def slow(tool, tool_input, **kw):
        if "slow-marker" in json.dumps(tool_input):
            time.sleep(0.6)
        return real(tool, tool_input, **kw)
    monkeypatch.setattr(ar, "decide", slow)
    limit = egress_routes._SESSION_QUEUE_MAX
    sid = "sess-full-0001"
    first = asyncio.ensure_future(_call("echo slow-marker", sid))
    await asyncio.sleep(0.02)
    waiting = [asyncio.ensure_future(_call(f"ls -la #{i}", sid)) for i in range(limit)]
    await asyncio.sleep(0.02)
    out, elapsed = await _call("ls -la #extra", sid)
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    assert elapsed < 0.05
    await asyncio.gather(first, *waiting)


def test_a_turn_is_released_when_the_loop_that_took_it_no_longer_runs():
    """The turn is ended from the worker thread. The loop that took the turn
    may have stopped by then without being closed (a caller that ran the
    route to completion): the release must not wait for that loop, or the
    session's next call waits its whole deadline and is held."""
    from securevector.app.server.routes import egress

    queue = egress._SessionQueue()
    took = asyncio.new_event_loop()
    try:
        took.run_until_complete(queue.lock.acquire())
        # `took` is not running any more, and not closed.
        queue.release_from_any_thread(took)

        async def next_call():
            await asyncio.wait_for(queue.lock.acquire(), 1.0)
            queue.lock.release()

        asyncio.run(next_call())
    finally:
        took.close()
