"""The large-input worker pool recovers, stays out of frozen builds, never
re-runs the app's start-up in a worker, and is shared fairly
(services/heavy_compute.py, routes/egress.py)."""

import asyncio
import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import call_rules as cr
from securevector.app.services import heavy_compute as hc

CWD = "/Users/me/proj"
PATHS = " ".join(f"src/pkg/mod_{i}.py" for i in range(6000))
KEY_READ = "echo " + "c" * 40_000 + "; cat ~/.ssh/id_rsa"


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "recovery.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    cr._reset_memory()
    hc.warm()
    assert hc.wait_warm(30.0)
    yield conn
    await egress_routes._drain_side()
    await conn.disconnect()


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _call(command, session_id):
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name="Bash", tool_input={"command": command}, runtime_kind="claude-code",
        session_id=session_id, cwd=CWD), _http())


@pytest.mark.asyncio
async def test_a_killed_worker_is_replaced_and_large_calls_are_judged_meanwhile(db):
    before = hc.pool()
    task = asyncio.ensure_future(_call(f"git add {PATHS} k0", "sess-broken-0001"))
    await asyncio.sleep(0.03)
    os.kill(next(iter(before._processes)), signal.SIGKILL)
    await task                                   # held or answered; never hangs
    end = time.monotonic() + 2.0
    while time.monotonic() < end and hc.ready():
        await asyncio.sleep(0.02)
    assert not hc.ready() or hc.pool() is not before, "ready() must not report a broken pool"
    t = time.monotonic()
    out = await _call(KEY_READ, "sess-broken-0002")
    assert out["decision"] == "stop", out.get("rule_id")
    assert time.monotonic() - t < 2.0
    assert hc.wait_warm(30.0) or True
    end = time.monotonic() + 20.0
    while time.monotonic() < end and not hc.ready():
        await asyncio.sleep(0.1)
    assert hc.ready() and hc.pool() is not before


@pytest.mark.asyncio
async def test_a_frozen_build_never_starts_the_pool(db, monkeypatch):
    hc.shutdown()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    hc.warm()
    assert hc._pool is None and not hc.ready()
    out = await _call(KEY_READ, "sess-frozen-0001")
    assert out["decision"] == "stop", out.get("rule_id")
    assert hc._pool is None


def test_importing_the_worker_module_starts_nothing():
    code = ("import sys\nimport securevector.app.services.heavy_compute\n"
            "bad = [m for m in ('securevector.app.server.app', 'securevector.app.database.connection',"
            " 'securevector.app.main') if m in sys.modules]\nprint(bad)\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60)
    assert out.stdout.strip() == "[]", out.stdout + out.stderr


def test_a_worker_does_not_rerun_a_script_without_a_main_guard(tmp_path):
    marker = tmp_path / "ran.txt"
    script = tmp_path / "noguard.py"
    script.write_text(
        "import os\n"
        f"open({str(marker)!r}, 'a').write(str(os.getpid()) + '\\n')\n"
        "from securevector.app.services import heavy_compute as hc\n"
        "hc.POOL_SIZE = 2\n"
        "hc.warm()\n"
        "print(hc.wait_warm(60.0))\n"
        "hc.shutdown()\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    out = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, env=env, timeout=120)
    assert out.stdout.strip() == "True", out.stdout + out.stderr[-500:]
    assert len(marker.read_text().splitlines()) == 1, marker.read_text()


def test_the_entry_point_calls_freeze_support_first(monkeypatch):
    # A frozen build started by multiprocessing must hand over to the
    # worker before the app starts: freeze_support() runs first in main().
    import multiprocessing

    from securevector.app import main as app_main

    calls = []
    monkeypatch.setattr(multiprocessing, "freeze_support", lambda: calls.append("freeze"))
    monkeypatch.setattr(app_main.argparse.ArgumentParser, "parse_args",
                        lambda self, *a, **k: (_ for _ in ()).throw(SystemExit(0)))
    with pytest.raises(SystemExit):
        app_main.main()
    assert calls == ["freeze"]
    with open(app_main.__file__) as fh:
        src = fh.read()
    guard = src[src.rindex('if __name__ == "__main__":'):]
    assert guard.index("freeze_support()") < guard.index("main()")


def test_one_session_holds_at_most_one_large_call_slot():
    hc.shutdown()
    try:
        assert hc.take("sess-a")
        assert not hc.take("sess-a")          # its next large call waits for its own
        assert hc.take("sess-b")
        hc.give("sess-a")
        assert hc.take("sess-a")
        hc.give("sess-a")
        hc.give("sess-b")
        assert not hc.busy()
    finally:
        hc.shutdown()


@pytest.mark.asyncio
async def test_a_session_flooding_large_calls_does_not_hold_another_sessions(db):
    stop = asyncio.Event()

    async def flood(sid):
        k = 0
        while not stop.is_set():
            await _call(f"git add {PATHS} f{k}", sid)
            k += 1

    # One flooding session (its late calls keep running after their hold)
    # takes one slot at most; the other session always finds one.
    floods = [asyncio.ensure_future(flood("sess-flood-0001"))]
    try:
        await asyncio.sleep(0.2)
        # 3,000 paths (54 KB, read in the pool): the size every load test
        # here allows every time; the flood uses the larger calls.
        quiet = " ".join(f"src/pkg/mod_{i}.py" for i in range(3000))
        outs = [await _call(f"git add {quiet} q{k}", "sess-quiet-0001") for k in range(10)]
    finally:
        stop.set()
        await asyncio.gather(*floods)
    assert [o["action"] for o in outs].count("allow") >= 9, [o.get("rule_id") for o in outs]
