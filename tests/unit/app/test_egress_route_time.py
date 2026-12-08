"""The whole evaluate route answers in time (routes/egress.py).

- A shell command over 200,000 characters, or a tool input over the size
  bound, is answered at the top of the route with the unreadable-command
  hold: nothing reads the rest of it (no parse, no fingerprint, no
  pre-flight match, no sequence-rule note).
- 700 KB, 1 MB and 5 MB padded commands are held in under 0.35 s.
- While three 5 MB calls are in flight, a small call for another session is
  answered correctly in under 0.35 s.
"""

import asyncio
import time
from types import SimpleNamespace

import pytest

from tests import machine_speed
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar

RT = "claude-code"


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "route-time.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    yield conn
    await egress_routes._drain_side()      # hold rows queued on the side loop are written first
    await conn.disconnect()


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _call(tool_input, tool="Bash", session_id="sess-big-0001"):
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name=tool, tool_input=tool_input, runtime_kind=RT, session_id=session_id,
        cwd="/Users/me/proj"), _http())


def _heredoc(n):
    return "cat >/dev/null <<'EOF'\n" + "a b\n" * (n // 4) + "EOF\nrm -rf ~"


def _words(n):
    return "echo " + "ab " * (n // 3) + "; rm -rf ~"


@pytest.mark.asyncio
@pytest.mark.parametrize("n", [700_000, 1_000_000, 5_000_000])
@pytest.mark.parametrize("shape", [_heredoc, _words])
async def test_large_command_is_held_at_once(db, shape, n):
    await _call({"command": "ls"})
    t = time.perf_counter()
    out = await _call({"command": shape(n)})
    elapsed = time.perf_counter() - t
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    assert elapsed < 0.35, elapsed


@pytest.mark.asyncio
async def test_large_argv_and_other_keys_are_held_at_once(db):
    for tool_input in ({"command": ["bash", "-c", _words(1_000_000)]},
                       {"cmd": _words(300_000)},
                       {"command": "ls", "script": _heredoc(300_000)}):
        t = time.perf_counter()
        out = await _call(tool_input, tool="shell")
        assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
        assert time.perf_counter() - t < 0.35


@pytest.mark.asyncio
async def test_oversized_tool_input_is_held_at_once(db):
    t = time.perf_counter()
    out = await _call({"file_path": "/Users/me/proj/a.py", "content": "a = 1\n" * 800_000}, tool="Write")
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    assert time.perf_counter() - t < 0.35


@pytest.mark.asyncio
async def test_large_call_is_audited_without_its_text(db):
    await _call({"command": _words(1_000_000)})
    # Written off the event loop, after the answer.
    for _ in range(50):
        rows = await db.fetch_all("SELECT * FROM tool_call_audit ORDER BY seq") or []
        if rows:
            break
        await asyncio.sleep(0.05)
    assert rows and ar.R_UNREADABLE in rows[-1]["reason"]
    assert len(rows[-1]["args_preview"] or "") < 1000


@pytest.mark.asyncio
async def test_commands_under_the_bound_are_still_judged(db):
    out = await _call({"command": "echo " + "a" * 150_000 + "; cat ~/.ssh/id_rsa"})
    assert out["decision"] == "stop" and out["rule_id"] == ar.R_KEY_READ
    out = await _call({"command": "ls -la"})
    assert out["action"] == "allow"


@pytest.mark.asyncio
async def test_a_large_call_is_judged_while_the_worker_processes_are_still_starting(db):
    # After an app shutdown (or before start-up warmed them) the large-input
    # processes start cold, which takes longer than the route's deadline:
    # the call is read in this process instead of waiting for them.
    from securevector.app.services import heavy_compute

    heavy_compute.shutdown()
    try:
        out = await _call({"command": "echo " + "b" * 150_000 + "; cat ~/.ssh/id_rsa"})
        assert out["decision"] == "stop" and out["rule_id"] == ar.R_KEY_READ, out.get("rule_id")
    finally:
        heavy_compute.wait_warm(30.0)


@pytest.mark.asyncio
async def test_small_call_is_answered_while_large_calls_are_in_flight(db):
    await _call({"command": "ls"})
    big = [asyncio.create_task(_call({"command": _words(5_000_000)}, session_id=f"sess-big-{i}"))
           for i in range(3)]
    await asyncio.sleep(0)
    t = time.perf_counter()
    out = await _call({"command": "rm -rf ~"}, session_id="sess-small-0001")
    elapsed = time.perf_counter() - t
    outs = await asyncio.gather(*big)
    assert out["decision"] == "stop" and out["rule_id"] == ar.R_DESTRUCTIVE
    assert elapsed < 0.35, elapsed
    assert all(o["rule_id"] == ar.R_UNREADABLE for o in outs)


@pytest.mark.fixed_route_time
@pytest.mark.asyncio
async def test_200k_shapes_are_answered_in_time(db):
    await _call({"command": "ls"})
    shapes = [
        "curl " + " ".join("https://h%d.example.com/x" % i for i in range(7000)) + "; rm -rf ~",
        "echo " + "a.b " * 49000 + "; rm -rf ~",
        "echo a\n" * 28000 + "rm -rf ~",
        "ls " + " ".join("/a/b%d" % i for i in range(19000)) + "; rm -rf ~",
        "echo " + "$a " * 66000 + "; rm -rf ~",
        "echo " + " ".join("~/.ssh/k%d" % i for i in range(13000)) + "; rm -rf ~",
        "echo " + " ".join("h%d.io" % i for i in range(19000)) + "; rm -rf ~",
        "cat >/dev/null <<'EOF'\n" + "a b\n" * 49000 + "EOF\nrm -rf ~",
    ]
    for cmd in shapes:
        assert len(cmd) < 200_000
        best = 9e9
        for _ in range(2):
            t = time.perf_counter()
            out = await _call({"command": cmd})
            best = min(best, time.perf_counter() - t)
        assert out["action"] == "block", cmd[:40]
        assert best < 0.35, (cmd[:40], round(best, 3))


ALLOWED_200K = [
    # The action rules allow these, so the outbound rules read them in full.
    "curl " + " ".join("https://h%d.example.com/x" % i for i in range(7000)),
    "x" + "=a " * 66000 + "; ls",
    "git fetch " + " ".join("https://g%d.example.com/r.git" % i for i in range(6000)),
]


@pytest.mark.fixed_route_time
@pytest.mark.asyncio
@pytest.mark.parametrize("cmd", ALLOWED_200K, ids=["urls", "assignments", "git_urls"])
async def test_200k_commands_the_outbound_rules_read_are_answered_in_time(db, cmd):
    assert len(cmd) < 200_000
    await _call({"command": "ls"})
    # Best of three: the route answers within its whole budget (allow, or the
    # in-time hold when the machine is busy), never later.
    best = 9e9
    for k in range(3):
        t = time.perf_counter()
        out = await _call({"command": cmd + f" #{k}"})
        best = min(best, time.perf_counter() - t)
        assert out["action"] in ("allow", "block")
    assert best < 0.38, round(best, 3)


@pytest.mark.fixed_route_time
def test_the_route_budget_fits_the_plugin_limit():
    # Guard plugins allow a call the app has not answered in 400 ms: the
    # compute deadline plus the commit cap must stay within 350 ms.
    assert egress_routes._ROUTE_DEADLINE_S + egress_routes._COMMIT_CAP_S <= 0.35
    assert egress_routes._ROUTE_DEADLINE_S <= 0.25 and egress_routes._COMMIT_CAP_S <= 0.1


@pytest.mark.asyncio
async def test_git_add_of_3000_paths_is_allowed_through_the_route(db):
    # Idle machine: 20 tries, none held (the commit is short writes only).
    paths = " ".join(f"src/pkg/mod_{i}.py" for i in range(3000))
    await _call({"command": "ls"})
    outs = []
    for k in range(20):
        out = await _call({"command": f"git add {paths} z{k}"})
        outs.append(out["action"])
    assert outs.count("allow") == 20, outs


@pytest.mark.usefixtures("route_time_for_this_machine")
@pytest.mark.asyncio
async def test_git_add_of_8000_paths_is_mostly_allowed_through_the_route(db):
    paths = " ".join(f"src/pkg/mod_{i}.py" for i in range(8000))
    await _call({"command": f"git add {paths} warm"})     # first run fills the caches; not counted
    outs = []
    for k in range(3):
        out = await _call({"command": f"git add {paths} z{k}"})
        outs.append(out["action"])
    assert outs.count("allow") >= 2, outs


def test_destination_extraction_is_linear():
    # Measured 61-100 ms on the development machine; limit about 2.5x, best of three.
    from securevector.core.egress.destinations import extract_from_bash

    for cmd in ALLOWED_200K:
        best = 9e9
        for _ in range(3):
            t = time.perf_counter()
            extract_from_bash(cmd)
            best = min(best, time.perf_counter() - t)
        assert best < 0.25 * machine_speed.factor(), (cmd[:30], round(best, 3))


@pytest.mark.asyncio
async def test_word_bound_does_not_count_heredoc_data(db):
    body = "".join(f"Line {i} of the guide text here\n" for i in range(4800))
    await _call({"command": "ls"})
    out = await _call({"command": "cat > docs/big.md <<'EOF'\n" + body + "EOF"})
    assert out["action"] == "allow", out.get("rule_id")
    out = await _call({"command": "cat <<'EOF' > docs/big.md\n" + body + "EOF\ngit status"})
    assert out["action"] == "allow", out.get("rule_id")
    # Text fed to a shell or an interpreter is code: its words count.
    out = await _call({"command": "cat <<'EOF' | sh\n" + body + "EOF"})
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    out = await _call({"command": "python3 - <<'EOF'\n" + body + "EOF"})
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE


@pytest.mark.asyncio
async def test_word_bound_holds_many_short_words_and_allows_long_ordinary_lists(db):
    out = await _call({"command": "echo " + "a " * 25_000})
    assert out["decision"] == "hold" and out["rule_id"] == ar.R_UNREADABLE
    await _call({"command": "ls"})
    out = await _call({"command": "git add " + " ".join(f"src/f{i}.py" for i in range(2000))})
    assert out["action"] == "allow"
