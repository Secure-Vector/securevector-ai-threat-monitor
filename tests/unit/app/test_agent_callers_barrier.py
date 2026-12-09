"""The caller check does not depend on a hook call having been recorded at the
right moment: a session whose recorded process is gone is looked up while
the hook's connection is open, a recorded process that keeps calling stays
recorded, a full table never fails open, and an agent harness above the
requester is refused at check time even when nothing was recorded."""

import asyncio
import os
import sys
import time as _time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from securevector.app.services import agent_callers as ac
from securevector.app.services import decisions

P = ac.Proc
B = 8_000_000
APP = os.getpid()


@pytest.fixture(autouse=True)
def env(monkeypatch):
    ac.reset()
    clock = {"t": 1000.0}
    monkeypatch.setattr(ac, "_now", lambda: clock["t"])
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(decisions, "_is_local_peer", lambda request, host: True)
    state = {"table": {}, "peer": set(), "open": True, "alive": set()}

    def table():
        t = dict(state["table"])
        t[APP] = P(APP, 1, "python3", "app", "python3 -m securevector.app.main")
        return t

    def peer_pids(*a):
        _time.sleep(0.03)                       # lsof takes a moment
        return set(state["peer"]) if state["open"] else None

    monkeypatch.setattr(ac, "snapshot", table)
    monkeypatch.setattr(ac, "light_snapshot", table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table().values()})
    monkeypatch.setattr(decisions, "peer_pids", peer_pids)
    # A process is live while the test says so (pid plus a start stamp).
    monkeypatch.setattr(ac, "_stamp", lambda pid: ("s", pid) if pid in state["alive"] else None,
                        raising=False)
    state["clock"] = clock
    yield state
    ac.reset()


def _rq():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1", port=50000),
                           url=SimpleNamespace(port=8741), scope={"server": ("127.0.0.1", 8741)},
                           app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)))


def _check():
    asyncio.run(decisions.refuse_governed_caller(_rq()))


def _status():
    try:
        _check()
    except HTTPException as exc:
        return exc.status_code
    return 200


def _tree(state, agent, name="myagent", args=None):
    """launchd > Terminal > -zsh > agent > sh -c > node hook ; agent > curl."""
    base = {
        1: P(1, 0, "launchd", "s1", "launchd"),
        B + 100: P(B + 100, 1, "Terminal", "t", "Terminal"),
        B + 200: P(B + 200, B + 100, "zsh", "z", "-zsh"),
        agent: P(agent, B + 200, name, f"a{agent}", args or name),
        agent + 10: P(agent + 10, agent, "sh", f"sh{agent}", "/bin/sh -c node hook.js"),
        agent + 20: P(agent + 20, agent + 10, "node", f"h{agent}", "node hook.js"),
        agent + 40: P(agent + 40, agent, "curl", f"c{agent}", "curl"),
    }
    state["table"].update(base)
    state["alive"].update(base)
    return agent + 20, agent + 40


def _hook_call(state, hook, session_id):
    """One hook call: the connection is open while the route runs, and
    closes once the hook has its answer."""
    state["peer"], state["open"] = {hook}, True

    async def go():
        await ac.observe_first(_rq(), "claude-code", session_id, 0.5)
        state["open"] = False                   # answered: the hook exits

    asyncio.run(go())                           # a background lookup now finds nothing


def _child_asks(state, child):
    state["peer"], state["open"] = {child}, True
    return _status()


def test_a_new_process_reusing_a_session_id_is_recorded_at_once(env):
    hook1, _ = _tree(env, B + 1000)
    _hook_call(env, hook1, "sess-resume")
    # The first agent exits; a new one resumes the same session right away.
    for pid in list(env["table"]):
        if B + 1000 <= pid < B + 1100:
            env["table"].pop(pid)
            env["alive"].discard(pid)
    hook2, child2 = _tree(env, B + 2000)
    env["clock"]["t"] += 5
    _hook_call(env, hook2, "sess-resume")
    assert _child_asks(env, child2) == 403


def test_two_agents_with_no_session_id_are_both_recorded(env):
    hook1, child1 = _tree(env, B + 1000)
    hook2, child2 = _tree(env, B + 2000)
    _hook_call(env, hook1, None)
    env["clock"]["t"] += 1
    _hook_call(env, hook2, None)
    assert _child_asks(env, child1) == 403
    assert _child_asks(env, child2) == 403


def test_an_agent_that_keeps_calling_for_thirteen_hours_stays_recorded(env):
    hook, child = _tree(env, B + 1000)
    _hook_call(env, hook, "sess-long")
    for _ in range(13):
        env["clock"]["t"] += 3600
        _hook_call(env, hook, "sess-long")
    assert _child_asks(env, child) == 403


def test_a_live_recorded_session_is_not_looked_up_again(env, monkeypatch):
    hook, _ = _tree(env, B + 1000)
    _hook_call(env, hook, "sess-cheap")
    calls = []
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: calls.append(a) or {hook})
    for _ in range(5):
        env["clock"]["t"] += 120
        asyncio.run(ac.observe_first(_rq(), "claude-code", "sess-cheap", 0.5))
    assert calls == []


def _fill_long_lived(env, n):
    """n fake agents that each made hook calls more than a minute apart."""
    t = env["table"]
    for i in range(n):
        root, hook = B + 100_000 + 2 * i, B + 100_001 + 2 * i
        t[root] = P(root, B + 200, "fakeagent", f"f{i}", "fakeagent")
        t[hook] = P(hook, root, "node", f"fh{i}", "node hook.js")
        env["alive"].update((root, hook))
    full = ac.snapshot()
    for i in range(n):
        ac.note_hook_caller({B + 100_001 + 2 * i}, "claude-code", f"fake-{i}", table=full)
    env["clock"]["t"] += 61
    for i in range(n):
        ac.note_hook_caller({B + 100_001 + 2 * i}, "claude-code", f"fake-{i}", table=full)


def test_a_full_table_of_long_lived_agents_never_lets_a_new_agents_child_through(env):
    env["table"].update({1: P(1, 0, "launchd", "s1", "launchd"),
                         B + 100: P(B + 100, 1, "Terminal", "t", "Terminal"),
                         B + 200: P(B + 200, B + 100, "zsh", "z", "-zsh")})
    _fill_long_lived(env, ac.MAX_ROOTS)
    hook, child = _tree(env, B + 1000)
    _hook_call(env, hook, "sess-real")
    assert _child_asks(env, child) in (403, 503)


def test_a_refused_registration_answers_503_with_one_plain_line(env):
    ac.note_refused_registration()
    env["peer"], env["open"] = {B + 999_999}, True
    with pytest.raises(HTTPException) as exc:
        _check()
    assert exc.value.status_code == 503
    assert "\n" not in exc.value.detail and "—" not in exc.value.detail
    env["clock"]["t"] += ac.UNRECORDABLE_S + 1
    assert _status() == 200


def test_a_short_lived_flood_right_after_a_real_registration_keeps_the_real_agent(env):
    env["table"].update({1: P(1, 0, "launchd", "s1", "launchd"),
                         B + 100: P(B + 100, 1, "Terminal", "t", "Terminal"),
                         B + 200: P(B + 200, B + 100, "zsh", "z", "-zsh")})
    # 511 short-lived entries, registered long ago, still running.
    t = env["table"]
    for i in range(ac.MAX_ROOTS - 1):
        root, hook = B + 100_000 + 2 * i, B + 100_001 + 2 * i
        t[root] = P(root, B + 200, "fakeagent", f"f{i}", "fakeagent")
        t[hook] = P(hook, root, "node", f"fh{i}", "node hook.js")
        env["alive"].update((root, hook))
    full = ac.snapshot()
    for i in range(ac.MAX_ROOTS - 1):
        ac.note_hook_caller({B + 100_001 + 2 * i}, "claude-code", f"old-{i}", table=full)
    env["clock"]["t"] += 600
    hook, child = _tree(env, B + 1000)
    _hook_call(env, hook, "sess-real")
    for j in range(50):                         # new short-lived entries right after
        root, fh = B + 300_000 + 2 * j, B + 300_001 + 2 * j
        t[root] = P(root, B + 200, "fakeagent", f"n{j}", "fakeagent")
        t[fh] = P(fh, root, "node", f"nh{j}", "node hook.js")
        env["alive"].update((root, fh))
        ac.note_hook_caller({fh}, "claude-code", f"new-{j}", table=ac.snapshot())
        env["clock"]["t"] += 0.1
    assert B + 1000 in ac._roots
    assert _child_asks(env, child) == 403


def test_eviction_never_removes_an_entry_younger_than_two_minutes(env):
    t = env["table"]
    t.update({1: P(1, 0, "launchd", "s1", "launchd"), B + 100: P(B + 100, 1, "Terminal", "t", "Terminal"),
              B + 200: P(B + 200, B + 100, "zsh", "z", "-zsh")})
    pids = []
    for i in range(ac.MAX_ROOTS + 5):
        root, hook = B + 100_000 + 2 * i, B + 100_001 + 2 * i
        t[root] = P(root, B + 200, "fakeagent", f"f{i}", "fakeagent")
        t[hook] = P(hook, root, "node", f"fh{i}", "node hook.js")
        pids.append(root)
    full = ac.snapshot()
    for i in range(ac.MAX_ROOTS + 5):
        ac.note_hook_caller({B + 100_001 + 2 * i}, "claude-code", f"s{i}", table=full)
        env["clock"]["t"] += 0.01
    assert all(p in ac._roots for p in pids[: ac.MAX_ROOTS])
    assert ac.unrecordable()


# --- the second barrier: an agent harness above the requester ----------------------------


@pytest.mark.parametrize("name,args", [
    ("claude", "claude"),
    ("codex", "codex"),
    ("cursor-agent", "cursor-agent"),
    ("copilot", "copilot"),
    ("gemini", "gemini"),
    ("antigravity", "antigravity"),
    ("opencode", "opencode"),
    ("openclaw", "openclaw"),
    ("hermes", "hermes"),
    ("node", "claude --resume"),                                         # exec -a claude
    ("node", "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
    ("node", "node /opt/homebrew/bin/codex"),
    ("python3", "python3 /Users/u/.local/bin/hermes chat"),
])
def test_a_requester_under_an_agent_harness_is_refused_with_nothing_recorded(env, name, args):
    _hook, child = _tree(env, B + 1000, name=name, args=args)
    assert not ac.has_entries()
    assert _child_asks(env, child) == 403


def test_a_requester_that_is_the_agent_itself_is_refused(env):
    _tree(env, B + 1000, name="claude")
    assert _child_asks(env, B + 1000) == 403


@pytest.mark.parametrize("name,args", [
    ("curl", "curl http://127.0.0.1:8741/api/jit/ui-token"),
    ("python3", "python3 manage.py runserver"),
    ("node", "node server.js"),
    ("Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor"),           # the IDE, not the agent
])
def test_a_plain_shell_or_browser_requester_is_allowed(env, name, args):
    t = env["table"]
    t.update({1: P(1, 0, "launchd", "s1", "launchd"), B + 100: P(B + 100, 1, "Terminal", "t", "Terminal"),
              B + 200: P(B + 200, B + 100, "zsh", "z", "-zsh"),
              B + 300: P(B + 300, B + 200, name, "x", args),
              B + 310: P(B + 310, B + 300, "curl", "y", "curl"),
              B + 800: P(B + 800, 1, "Safari", "b", "Safari")})
    assert _child_asks(env, B + 310) == 200
    assert _child_asks(env, B + 800) == 200


def test_the_apps_own_window_is_allowed_when_the_app_runs_under_an_agent(env, monkeypatch):
    t = env["table"]
    t.update({1: P(1, 0, "launchd", "s1", "launchd"), B + 300: P(B + 300, 1, "claude", "a", "claude")})
    table = ac.snapshot()
    table[APP] = P(APP, B + 300, "python3", "app", "python3 -m securevector.app.main")
    table[B + 960] = P(B + 960, APP, "WebKitNetworkProcess", "w", "WebKitNetworkProcess")
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    assert _child_asks(env, B + 960) == 200


# --- editors and desktop apps that host terminals are not agents -------------------------
#
# Procs carry (OS executable name, command line, executable path): the name
# is what the OS reports (ucomm, truncated), the path what proc_pidpath or
# /proc/<pid>/exe gives; the command line has no word boundaries.

CURSOR = "/Applications/Cursor.app/Contents/MacOS/Cursor"
CURSOR_PLUGIN = ("/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/"
                 "Cursor Helper (Plugin)")
CLAUDE_DESKTOP = "/Applications/Claude.app/Contents/MacOS/Claude"
CLAUDE_HELPER = "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
CODE_HELPER = ("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/"
               "MacOS/Code Helper (Plugin)")
CODE = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"


def _host_chain(env, app_name, app_exe, helper_name, helper_exe):
    t = env["table"]
    t.update({
        1: P(1, 0, "launchd", "s1", "launchd"),
        B + 100: P(B + 100, 1, app_name, "a", app_exe, exe=app_exe),
        B + 110: P(B + 110, B + 100, helper_name, "h", helper_exe + " --type=utility --user-data-dir=/x",
                   exe=helper_exe),
        B + 200: P(B + 200, B + 110, "zsh", "z", "/bin/zsh -il", exe="/bin/zsh"),
    })
    return B + 200


@pytest.mark.parametrize("app_name, app_exe, helper_name, helper_exe", [
    ("Cursor", CURSOR, "Cursor Helper (P", CURSOR_PLUGIN),
    ("Claude", CLAUDE_DESKTOP, "Claude Helper", CLAUDE_HELPER),
    ("Electron", CODE, "Code Helper (Plu", CODE_HELPER),
])
def test_a_person_in_an_editors_terminal_is_allowed(env, app_name, app_exe, helper_name, helper_exe):
    shell = _host_chain(env, app_name, app_exe, helper_name, helper_exe)
    env["table"][B + 300] = P(B + 300, shell, "curl", "c", "curl http://127.0.0.1:8741/api/jit/ui-token",
                              exe="/usr/bin/curl")
    env["table"][B + 310] = P(B + 310, shell, "python3.13", "p",
                              "/opt/homebrew/bin/python3 -m securevector.app.cli session list")
    assert _child_asks(env, B + 300) == 200
    assert _child_asks(env, B + 310) == 200


def test_an_editors_processes_are_not_agents_without_an_exe_path(env):
    # Where the OS path is not known, the command line's bundle path is not
    # split into a program name.
    for name, args in (("Cursor Helper (P", CURSOR_PLUGIN + " --type=utility"),
                       ("Claude Helper", CLAUDE_HELPER + " --type=renderer"),
                       ("Claude", CLAUDE_DESKTOP), ("Cursor", CURSOR)):
        assert not ac.is_harness(P(B + 1, 1, name, "x", args)), args


def test_the_claude_cli_in_an_editors_terminal_is_still_an_agent(env):
    shell = _host_chain(env, "Cursor", CURSOR, "Cursor Helper (P", CURSOR_PLUGIN)
    env["table"][B + 300] = P(B + 300, shell, "claude", "c", "claude", exe="/Users/u/.local/bin/claude")
    env["table"][B + 310] = P(B + 310, B + 300, "curl", "u", "curl http://127.0.0.1:8741/api/jit/ui-token")
    assert _child_asks(env, B + 310) == 403


@pytest.mark.parametrize("name, args, agent", [
    ("node", "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js", True),
    ("node", "node /path with spaces/codex/bin/codex.js", True),
    ("node", "node --no-warnings /opt/tools/opencode/bin/opencode.js run", True),
    ("python3.13", "python3 manage.py hermes", False),
    ("node", "node server.js claude codex", False),
    ("node", "node -e require('x').claude()", False),
    ("python3.13", "python3 -m hermes chat", True),
])
def test_an_interpreter_is_an_agent_only_by_its_script(name, args, agent):
    assert ac.is_harness(P(B + 1, 1, name, "x", args)) is agent, args


def test_a_renamed_interpreter_under_an_agent_is_refused_through_the_ancestor(env):
    _hook, _child = _tree(env, B + 1000, name="claude", args="claude")
    env["table"][B + 1050] = P(B + 1050, B + 1000, "mynode", "m", "/tmp/mynode /tmp/x.js", exe="/tmp/mynode")
    env["table"][B + 1060] = P(B + 1060, B + 1050, "curl", "c", "curl")
    assert _child_asks(env, B + 1060) == 403


# --- the liveness stamp on this platform -------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="no start stamp on Windows")
def test_the_start_stamp_reads_this_process_and_not_a_missing_one(monkeypatch):
    monkeypatch.undo()
    s1 = ac._stamp(os.getpid())
    assert s1 is not None and ac._stamp(os.getpid()) == s1
    assert ac._stamp(2_000_000_000) is None
    t = _time.perf_counter()
    for _ in range(200):
        ac._stamp(os.getpid())
    assert (_time.perf_counter() - t) / 200 < 0.0005
