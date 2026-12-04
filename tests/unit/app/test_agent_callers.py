"""Agent process trees seen through plugin hooks (services/agent_callers.py)
and their use by the caller check on person routes (services/decisions.py)."""

import asyncio
import os
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from securevector.app.services import agent_callers as ac
from securevector.app.services import decisions

P = ac.Proc
APP = os.getpid()


@pytest.fixture(autouse=True)
def _clean_registry(monkeypatch):
    ac.reset()
    clock = {"t": 1000.0}
    monkeypatch.setattr(ac, "_now", lambda: clock["t"])
    # Hook calls record with the table without command lines; tests that
    # stand in a table for `snapshot` stand it in for both.
    monkeypatch.setattr(ac, "light_snapshot", lambda: ac.snapshot())
    yield clock
    ac.reset()


def _table(*procs):
    return {p.pid: p for p in procs}


def _base(agent_name="claude", agent_args=None):
    """launchd > Terminal > login zsh > agent > sh -c > node hook script."""
    return _table(
        P(1, 0, "launchd", "s1", "/sbin/launchd"),
        P(100, 1, "Terminal", "s100", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
        P(200, 100, "zsh", "s200", "-zsh"),
        P(300, 200, agent_name, "s300", agent_args or agent_name),
        P(310, 300, "sh", "s310", "/bin/sh -c node hook.js"),
        P(320, 310, "node", "s320", "node /Users/u/.claude/plugins/cache/sv/claude-code/hooks/pre-tool-use.js"),
    )


# --- which ancestor is remembered ---------------------------------------------------------


@pytest.mark.parametrize("name", ["claude", "codex", "cursor", "cursor-agent", "copilot", "gemini",
                                  "antigravity", "opencode", "openclaw", "hermes", "govrun",
                                  "Cursor", "claude.exe"])
def test_nearest_agent_executable_is_the_root(name):
    assert ac.roots_for({320}, _base(name)) == {(300, "s300")}


@pytest.mark.parametrize("name,args", [
    ("node", "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js --resume"),
    ("node", "/opt/homebrew/bin/node /opt/homebrew/bin/codex exec"),
    ("node", "node /usr/lib/node_modules/@github/copilot/index.js"),
    ("node", "node /usr/lib/node_modules/@google/gemini-cli/dist/index.js"),
    ("bun", "bun /Users/u/.bun/bin/opencode"),
    ("node", "node --no-warnings /usr/lib/node_modules/openclaw/dist/index.js gateway"),
    ("python3", "/usr/bin/python3 /Users/u/.local/bin/hermes chat"),
    ("gh", "gh copilot suggest"),
])
def test_interpreter_or_wrapper_naming_an_agent_is_the_root(name, args):
    assert ac.roots_for({320}, _base(name, args)) == {(300, "s300")}


def test_plain_interpreter_and_gh_are_not_agents():
    # Not an agent: the fallback (the hook's parent and grandparent) applies.
    for name, args in (("node", "node server.js"), ("gh", "gh pr list"), ("python3", "python3 app.py")):
        assert ac.roots_for({320}, _base(name, args)) == {(310, "s310"), (300, "s300")}


def test_the_hook_script_itself_is_never_the_root():
    t = _base("mystery-tool")
    assert (320, "s320") not in ac.roots_for({320}, t)


def test_an_in_process_plugin_peer_is_its_own_root():
    t = _base()
    t[330] = P(330, 200, "opencode", "s330", "opencode")
    assert ac.roots_for({330}, t) == {(330, "s330")}


def test_unrecognised_agent_falls_back_to_parent_and_grandparent():
    assert ac.roots_for({320}, _base("mystery-tool")) == {(310, "s310"), (300, "s300")}


# --- where the walk stops -----------------------------------------------------------------


def test_stops_at_an_interactive_login_shell():
    # A program the person ran in their own terminal.
    t = _base()
    t[400] = P(400, 200, "curl", "s400", "curl")
    assert ac.roots_for({400}, t) == set()


@pytest.mark.parametrize("emulator", ["Terminal", "iTerm2", "tmux", "screen", "sshd", "wezterm-gui",
                                      "gnome-terminal-server", "kitty", "WindowsTerminal.exe", "launchd",
                                      "systemd", "login"])
def test_stops_at_terminals_multiplexers_and_session_processes(emulator):
    t = _table(
        P(1, 0, "init", "s1", "init"),
        P(50, 1, "something", "s50", "something"),
        P(100, 50, emulator, "s100", emulator),
        P(200, 100, "zsh", "s200", "zsh"),            # interactive, not a login shell
        P(320, 200, "node", "s320", "node hook.js"),
    )
    assert ac.roots_for({320}, t) == set()
    # The emulator itself is never recorded either.
    t[320] = P(320, 100, "node", "s320", "node hook.js")
    assert ac.roots_for({320}, t) == set()


def test_an_agent_above_a_stop_is_not_reached():
    t = _table(
        P(1, 0, "launchd", "s1", "launchd"),
        P(650, 1, "claude", "s650", "claude"),
        P(700, 650, "Terminal", "s700", "Terminal"),
        P(710, 700, "zsh", "s710", "-zsh"),
        P(720, 710, "node", "s720", "node hook.js"),
    )
    assert ac.roots_for({720}, t) == set()


def test_stops_at_pid_one_and_children_of_pid_one():
    t = _table(
        P(1, 0, "launchd", "s1", "launchd"),
        P(600, 1, "SomeApp", "s600", "SomeApp"),
        P(610, 600, "node", "s610", "node hook.js"),
    )
    assert ac.roots_for({610}, t) == set()


def test_never_records_the_app_or_its_parent():
    parent = os.getppid()
    t = _table(
        P(1, 0, "launchd", "s1", "launchd"),
        P(parent, 1, "mystery", "sp", "mystery"),
        P(APP, parent, "python3", "sa", "python3 -m securevector.app.main"),
        P(900, APP, "node", "s900", "node hook.js"),
    )
    assert ac.roots_for({900}, t) == set()
    t2 = _table(
        P(1, 0, "launchd", "s1", "launchd"),
        P(5, 1, "x", "s5", "x"),
        P(parent, 5, "claude", "sp", "claude"),
        P(901, parent, "node", "s901", "node hook.js"),
    )
    assert ac.roots_for({901}, t2) == set()


# --- the registry -------------------------------------------------------------------------


def test_recording_and_lookup():
    t = _base()
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    assert ac.agent_roots(table=t) == {300}
    assert ac.has_entries()


def test_bounded_least_recently_seen_evicted(_clean_registry):
    clock = _clean_registry
    big = {1: P(1, 0, "launchd", "s1", "launchd"), 2: P(2, 1, "x", "s2", "x")}
    for i in range(ac.MAX_ROOTS + 50):
        root, hook = 10_000 + 2 * i, 10_001 + 2 * i
        big[root] = P(root, 2, "claude", f"r{i}", "claude")
        big[hook] = P(hook, root, "node", f"h{i}", "node hook.js")
    first_root = 10_000
    ac.note_hook_caller({10_001}, "claude-code", "keep", table=big)
    for i in range(1, ac.MAX_ROOTS + 50):
        clock["t"] += 1
        ac.note_hook_caller({10_001 + 2 * i}, "claude-code", f"s{i}", table=big)
        if i == ac.MAX_ROOTS + 40:  # seen again near the end: moves to the back of the queue
            ac.note_hook_caller({10_001}, "claude-code", "keep", table=big)
    roots = ac.agent_roots(table=big)
    assert len(roots) == ac.MAX_ROOTS
    # When full, the newest short-lived entry older than two minutes gives
    # way (a flood of new agents can push out neither the ones already known
    # nor one that just registered), and a live agent with hook calls for
    # over a minute is never evicted.
    assert 10_002 in roots
    assert 10_000 + 2 * (ac.MAX_ROOTS + 48) in roots
    assert first_root in roots


def test_entries_expire_twelve_hours_after_last_seen(_clean_registry):
    clock = _clean_registry
    t = _base()
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    clock["t"] += 11 * 3600
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    clock["t"] += 11 * 3600
    assert ac.agent_roots(table=t) == {300}
    clock["t"] += 3600 + 1
    assert ac.agent_roots(table=t) == set()
    assert not ac.has_entries()


def test_a_reused_pid_is_not_the_old_agent():
    t = _base()
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    later = dict(t)
    later[300] = P(300, 200, "claude", "another-start", "claude")
    assert ac.agent_roots(table=later) == set()
    del later[300]
    assert ac.agent_roots(table=later) == set()


def test_no_start_time_relies_on_expiry_only():
    t = _base()
    t[300] = P(300, 200, "claude.exe", None, None)
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    assert ac.agent_roots(table=t) == {300}


def test_unreadable_table_keeps_every_unexpired_root():
    t = _base()
    ac.note_hook_caller({320}, "claude-code", "sess-1", table=t)
    assert ac.agent_roots(table=None, snapshot=lambda: None) == {300}


def test_forget_drops_only_that_sessions_roots():
    t = _base()
    t[330] = P(330, 200, "codex", "s330", "codex")
    t[331] = P(331, 330, "node", "s331", "node hook.js")
    ac.note_hook_caller({320}, "claude-code", "a", table=t)
    ac.note_hook_caller({331}, "codex", "b", table=t)
    ac.note_hook_caller({331}, "codex", "c", table=t)
    ac.forget("a")
    assert ac.agent_roots(table=t) == {330}
    ac.forget("b")
    assert ac.agent_roots(table=t) == {330}
    ac.forget("c")
    assert ac.agent_roots(table=t) == set()


def test_empty_or_unknown_pids_record_nothing():
    t = _base()
    ac.note_hook_caller(set(), "claude-code", "a", table=t)
    ac.note_hook_caller({4242}, "claude-code", "a", table=t)
    ac.note_hook_caller({decisions.OTHER_USER}, "claude-code", "a", table=t)
    assert not ac.has_entries()


def test_snapshot_reads_this_process():
    table = ac.snapshot()
    if table is None:
        pytest.skip("no process table on this platform")
    me = table[os.getpid()]
    assert me.ppid == os.getppid() and me.name
    assert not ac.is_agent(me) or "claude" in str(me.args)


def test_windows_entries_carry_the_executable_name():
    class FakeKernel32:
        i = 0

        def CreateToolhelp32Snapshot(self, flags, pid):
            return 77

        def _fill(self, ref):
            rows = [(10, 4, "claude.exe"), (20, 10, "node.exe")]
            if self.i >= len(rows):
                return 0
            e = ref._obj
            e.th32ProcessID, e.th32ParentProcessID, e.szExeFile = rows[self.i]
            self.i += 1
            return 1

        def Process32FirstW(self, snap, ref):
            return self._fill(ref)

        Process32NextW = Process32FirstW

        def CloseHandle(self, snap):
            pass

    assert decisions._win_process_entries(FakeKernel32()) == {10: (4, "claude.exe"), 20: (10, "node.exe")}


# --- the caller check on person routes ----------------------------------------------------

# Fake pids above any real pid range, so os.getsid/getpgid never match them.
B = 9_000_000
AGENT, HOOK, TOOL, BROWSER, TASK, TASK_CHILD, WEBVIEW = B + 300, B + 320, B + 340, B + 800, B + 950, B + 951, B + 960
TREE = _table(
    P(1, 0, "launchd", "s1", "launchd"),
    P(B + 100, 1, "Terminal", "t", "Terminal"),
    P(B + 200, B + 100, "zsh", "z", "-zsh"),
    P(AGENT, B + 200, "claude", "a", "claude"),
    P(B + 310, AGENT, "sh", "sh", "/bin/sh -c node hook.js"),
    P(HOOK, B + 310, "node", "h", "node hook.js"),
    P(TOOL, AGENT, "curl", "c", "curl"),
    P(BROWSER, 1, "Safari", "b", "Safari"),
    P(TASK, 1, "claude", "g", "claude"),
    P(TASK_CHILD, TASK, "curl", "gc", "curl"),
    P(WEBVIEW, os.getpid(), "WebKitNetworkProcess", "w", "WebKitNetworkProcess"),
)


def _rq(manager=None, headers=None):
    return SimpleNamespace(headers=headers or {}, client=SimpleNamespace(host="127.0.0.1", port=50000),
                           url=SimpleNamespace(port=8741), scope={"server": ("127.0.0.1", 8741)},
                           app=SimpleNamespace(state=SimpleNamespace(terminal_manager=manager)))


@pytest.fixture
def caller(monkeypatch):
    """The connection's peer is `caller["pids"]`; the agent above HOOK is registered."""
    state = {"pids": {TOOL}}
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    table = dict(TREE)
    table[os.getpid()] = P(os.getpid(), AGENT, "python3", "app", "python3 -m securevector.app.main")
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: None if state["pids"] is None else set(state["pids"]))
    ac.note_hook_caller({HOOK}, "claude-code", "sess-1", table=table)
    assert ac.agent_roots() == {AGENT}
    return state


def _manager(pid):
    return SimpleNamespace(host=SimpleNamespace(list=lambda: [SimpleNamespace(pid=pid, alive=True)]))


def _check(req):
    asyncio.run(decisions.refuse_governed_caller(req))


def test_a_caller_inside_a_registered_agent_tree_is_refused(caller):
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 403 and exc.value.detail == decisions.REFUSED
    caller["pids"] = {HOOK}
    with pytest.raises(HTTPException):
        _check(_rq())


def test_the_persons_browser_is_allowed(caller):
    caller["pids"] = {BROWSER}
    _check(_rq())


def test_the_apps_own_window_is_allowed_even_when_the_app_runs_under_an_agent(caller):
    caller["pids"] = {WEBVIEW}
    _check(_rq())


def test_an_app_launched_session_is_still_refused(caller):
    caller["pids"] = {TASK_CHILD}
    with pytest.raises(HTTPException) as exc:
        _check(_rq(manager=_manager(TASK)))
    assert exc.value.status_code == 403
    # With no registered agent and a launched session, an unknown peer is the old 503.
    ac.reset()
    caller["pids"] = None
    with pytest.raises(HTTPException) as exc:
        _check(_rq(manager=_manager(TASK)))
    assert exc.value.status_code == 503 and exc.value.detail == decisions.UNCONFIRMED


@pytest.mark.parametrize("unknown", [None, set()])
def test_unknown_caller_with_a_live_registered_agent_is_refused(caller, unknown):
    caller["pids"] = unknown
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 503 and exc.value.detail == decisions.AGENT_UNCONFIRMED


def test_unknown_caller_when_the_registered_agent_has_exited_is_allowed(caller, monkeypatch):
    caller["pids"] = None
    gone = {p: v for p, v in TREE.items() if p != AGENT}
    monkeypatch.setattr(ac, "snapshot", lambda: gone)
    _check(_rq())


def test_unknown_caller_with_no_registered_agent_behaves_as_before(caller, monkeypatch):
    # The asker is looked up (the harness barrier needs it), and one that
    # cannot be looked up with nothing recorded is let through as before.
    ac.reset()
    caller["pids"] = None
    looked = []
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: looked.append(a))
    _check(_rq())
    assert len(looked) == 1


def test_check_turned_off_refuses_while_a_registered_agent_lives(caller, monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "0")
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 503 and exc.value.detail == decisions.AGENT_UNCONFIRMED
    ac.reset()
    _check(_rq())


def test_hook_requests_record_nothing_while_the_check_is_off(monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "0")

    async def go():
        return ac.observe(_rq(), "claude-code", "s")

    assert asyncio.run(go()) is None


# --- every route behind the person check ---------------------------------------------------

PERSON_MARKERS = ("require_person(", "_require_person(", "refuse_governed_caller(", "_require_ui_token(",
                  "require_person_token(")
PERSON_DEPS = ("require_local_origin", "_not_a_governed_task", "person_confirmed", "person_token")


def _walk(routes, prefix=""):
    for r in routes:
        if type(r).__name__ == "_IncludedRouter":
            yield from _walk(r.original_router.routes, prefix + (getattr(r.include_context, "prefix", "") or ""))
        else:
            yield prefix + (getattr(r, "path", "") or ""), r


def _dep_names(route):
    out = []
    stack = list(getattr(getattr(route, "dependant", None), "dependencies", []) or [])
    while stack:
        d = stack.pop()
        out.append(getattr(d.call, "__name__", ""))
        stack.extend(d.dependencies or [])
    return out


def person_routes():
    import inspect

    from securevector.app.server.app import create_app

    found = []
    for path, r in _walk(create_app().routes):
        methods = getattr(r, "methods", None) or set()
        ep = getattr(r, "endpoint", None)
        if ep is None:
            continue
        try:
            src = inspect.getsource(ep)
        except (OSError, TypeError):
            src = ""
        writes = sorted(methods - {"GET", "HEAD", "OPTIONS"})
        if not writes and not path.endswith("/ui-token"):
            continue
        if any(m in src for m in PERSON_MARKERS) or any(n in PERSON_DEPS for n in _dep_names(r)):
            for m in writes or ["GET"]:
                found.append((m, path))
    return sorted(set(found))


PERSON_ROUTES = person_routes()


def test_the_person_route_list_covers_the_control_routes():
    paths = {p for _, p in PERSON_ROUTES}
    for must in ("/api/jit/requests/{request_id}/approve", "/api/jit/requests/{request_id}/deny",
                 "/api/jit/grants/{grant_id}/revoke", "/api/jit/ui-token", "/api/settings",
                 "/api/egress/policy", "/api/tool-permissions/overrides/{tool_id}",
                 "/api/hooks/claude-code/install", "/api/hooks/claude-code/uninstall",
                 "/api/proxy/start", "/api/proxy/stop",
                 "/api/terminals/tasks/{task_id}/worktree/open",
                 "/api/feedback/marks", "/api/feedback/marks/{item_kind}/{item_id}"):
        assert must in paths, must
    assert len(PERSON_ROUTES) > 60


def _fill(path):
    import re

    return re.sub(r"\{[^}]+\}", lambda m: "claude-code" if m.group(0) == "{harness}" else "1", path)


def _sample(schema, spec, depth=0, name=""):
    """A minimal instance of a JSON schema: required fields only."""
    if depth > 8 or not isinstance(schema, dict):
        return None
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        return _sample(spec["components"]["schemas"][name], spec, depth + 1)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            options = [o for o in schema[key] if o.get("type") != "null"] or schema[key]
            return _sample(options[0], spec, depth + 1)
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        props = schema.get("properties", {})
        return {k: _sample(props.get(k, {}), spec, depth + 1, k) for k in schema.get("required", [])}
    if kind == "array":
        n = schema.get("minItems", 0)
        return [_sample(schema.get("items", {}), spec, depth + 1) for _ in range(n)]
    if kind == "integer":
        return max(int(schema.get("minimum", 1)), 1)
    if kind == "number":
        return max(float(schema.get("minimum", 1)), 1.0)
    if kind == "boolean":
        return False
    if kind == "string":
        import re

        alts = re.fullmatch(r"\^\(([^()]*)\)\$", str(schema.get("pattern", "")))
        if alts:
            return alts.group(1).split("|")[0]
        if "url" in name.lower():
            return "https://example.com"
        n = max(int(schema.get("minLength", 1)), 1)
        return "123456"[:n] if n <= 6 and "code" in str(schema.get("title", "")).lower() else "a" * n
    return None


def _body(client, method, path):
    spec = client.app.openapi()
    op = spec.get("paths", {}).get(path, {}).get(method.lower(), {})
    schema = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
    return _sample(schema, spec) if schema else {}


@pytest.fixture(scope="module")
def _shared_app(tmp_path_factory):
    from fastapi.testclient import TestClient

    from securevector.app.database import connection as db_module
    from securevector.app.database.connection import DatabaseConnection
    from securevector.app.database.migrations import run_migrations
    from securevector.app.server.app import create_app
    from securevector.app.terminals import routes as troutes

    from securevector.app.utils import instance_lock

    mp = pytest.MonkeyPatch()
    mp.delenv("SECUREVECTOR_INGRESS_TOKEN", raising=False)
    # Module scoped: set up before the per-test home, so the app's data
    # folder lock goes to a temp folder of its own.
    lock_dir = tmp_path_factory.mktemp("agent-callers-lock")
    mp.setattr(instance_lock, "_data_dir", lambda: lock_dir)
    db = DatabaseConnection(tmp_path_factory.mktemp("agent-callers") / "t.db")
    asyncio.run(run_migrations(db))
    old = db_module._db
    db_module._db = db
    app = create_app()

    async def _no_terminal_lock():
        return None

    for dep in (troutes.require_write, troutes.require_write_or_remote):
        app.dependency_overrides[dep] = _no_terminal_lock
    try:
        with TestClient(app, base_url="http://127.0.0.1:8741", client=("127.0.0.1", 50000)) as client:
            yield client
    finally:
        db_module._db = old
        asyncio.run(db.disconnect())
        mp.undo()


@pytest.fixture
def full_app(_shared_app, caller):
    return _shared_app


@pytest.mark.parametrize("method,path", PERSON_ROUTES)
def test_each_person_route_refuses_a_caller_in_an_agent_tree(full_app, method, path):
    from securevector.app.server.routes import jit_access

    headers = {"X-SV-UI-Token": jit_access._UI_TOKEN, "Origin": "http://127.0.0.1:8741",
               "Sec-Fetch-Site": "same-origin", "X-SV-Terminals": "1"}
    if path.endswith("/ui-token"):
        full_app.get("/")  # the page cookie
    res = full_app.request(method, _fill(path), headers=headers, json=_body(full_app, method, path))
    if res.status_code == 422:
        pytest.skip("body validation answers first: " + res.text[:300])
    assert res.status_code == 403, (res.status_code, res.text[:200])
    assert res.json()["detail"] == decisions.REFUSED


@pytest.mark.parametrize("method,path", [r for r in PERSON_ROUTES if not r[1].endswith("/ui-token")
                                          and not r[1].startswith("/api/remote-access/")])
def test_each_person_route_needs_the_token(full_app, method, path):
    res = full_app.request(method, _fill(path), headers={"Origin": "http://127.0.0.1:8741"},
                           json=_body(full_app, method, path))
    if res.status_code == 422:
        pytest.skip("body validation answers first: " + res.text[:300])
    assert res.status_code == 403, (res.status_code, res.text[:200])


def test_the_page_and_assets_are_still_served_to_an_agent_caller(full_app):
    assert full_app.get("/").status_code == 200
    assert full_app.get("/js/app.js").status_code == 200
    res = full_app.get("/api/jit/ui-token", headers={"Sec-Fetch-Site": "same-origin"})
    assert res.status_code == 403 and res.json()["detail"] == decisions.REFUSED


def test_the_page_cookie_alone_does_not_open_a_control_route(full_app):
    full_app.get("/")
    res = full_app.post("/api/jit/requests/1/deny", headers={"Sec-Fetch-Site": "same-origin"}, json={})
    assert res.status_code == 403


# --- recording from hook routes ------------------------------------------------------------


def _wait_recorded(timeout=3.0):
    import time as _t

    end = _t.monotonic() + timeout
    while _t.monotonic() < end:
        if not ac._tasks and not ac._inflight:
            return
        _t.sleep(0.01)


HOOK_CALLS = [
    ("POST", "/api/egress/evaluate", {"tool_name": "Bash", "tool_input": {"command": "ls"},
                                      "runtime_kind": "claude-code", "session_id": "sess-hook"}),
    ("GET", "/api/tool-permissions/synced-overrides?runtime=claude-code&session_id=sess-hook", None),
    ("POST", "/api/tool-permissions/call-audit", {"tool_id": "Bash", "function_name": "Bash", "action": "allow",
                                                  "runtime_kind": "claude-code", "session_id": "sess-hook"}),
    ("POST", "/analyze", {"text": "hello", "source": "claude-code-plugin",
                          "metadata": {"session_id": "sess-hook"}}),
]


@pytest.mark.parametrize("method,path,body", HOOK_CALLS)
def test_hook_routes_record_the_calling_agent(_shared_app, monkeypatch, method, path, body):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    seen = []
    monkeypatch.setattr(ac, "observe", lambda req, harness, sid: seen.append((harness, sid)))
    res = _shared_app.request(method, path, json=body)
    assert res.status_code == 200, res.text[:200]
    assert seen == [("claude-code", "sess-hook")]


def test_analyze_without_a_plugin_source_records_nothing(_shared_app, monkeypatch):
    seen = []
    monkeypatch.setattr(ac, "observe", lambda *a: seen.append(a))
    _shared_app.post("/analyze", json={"text": "hello", "source": "my-script"})
    assert seen == []


def test_a_failing_lookup_keeps_the_normal_hook_answer(_shared_app, monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    body = HOOK_CALLS[0][2]
    normal = _shared_app.post("/api/egress/evaluate", json=body).json()
    ac.reset()

    def boom(*a):
        raise RuntimeError("lookup failed")

    monkeypatch.setattr(decisions, "peer_pids", boom)
    res = _shared_app.post("/api/egress/evaluate", json=body)
    _wait_recorded()
    assert res.status_code == 200 and res.json()["action"] == normal["action"]
    assert not ac.has_entries()


def test_a_hook_call_registers_its_agent(_shared_app, monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(ac, "snapshot", lambda: TREE)
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: {HOOK})
    _shared_app.post("/api/egress/evaluate", json=HOOK_CALLS[0][2])
    _wait_recorded()
    assert ac.agent_roots(table=TREE) == {AGENT}


def _local_rq():
    return _rq()


def test_a_session_is_looked_up_once_while_its_process_runs(monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(ac, "_stamp", lambda pid: ("s", pid))   # the recorded process still runs
    calls = []
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: calls.append(a) or {HOOK})
    monkeypatch.setattr(ac, "snapshot", lambda: TREE)

    async def go():
        for _ in range(5):
            fut = ac.observe(_local_rq(), "claude-code", "s1")
            if fut is not None:
                await fut
        fut = ac.observe(_local_rq(), "codex", "s2")
        await fut

    asyncio.run(go())
    assert len(calls) == 2


def test_slow_lookups_pause_recording_and_log_once(monkeypatch, caplog, _clean_registry):
    clock = _clean_registry
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    assert ac.SLOW_LOOKUP_S == 0.5 and ac.SLOW_RUN == 5 and ac.PAUSE_S == 120
    times = iter(x * 0.6 for x in range(1000))
    monkeypatch.setattr(ac.time, "perf_counter", lambda: next(times))   # every lookup takes 600 ms
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: set())

    async def go(n, prefix):
        out = []
        for i in range(n):
            fut = ac.observe(_local_rq(), "claude-code", f"{prefix}{i}")
            out.append(fut)
            if fut is not None:
                await fut
        return out

    with caplog.at_level("WARNING", logger=ac.__name__):
        first = asyncio.run(go(5, "a"))
        assert all(f is not None for f in first)
        assert asyncio.run(go(2, "b")) == [None, None]   # paused after five slow ones in a row
        clock["t"] += ac.PAUSE_S + 1
        assert all(f is not None for f in asyncio.run(go(5, "c")))
    assert sum("slow" in r.getMessage() for r in caplog.records) == 1


def test_four_slow_lookups_do_not_pause(monkeypatch, _clean_registry):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    durations = iter([0.6, 0.6, 0.6, 0.6, 0.01] * 10)
    state = {"t": 0.0}

    def perf():
        return state["t"]

    def peer(*a):
        state["t"] += next(durations)
        return set()

    monkeypatch.setattr(ac.time, "perf_counter", perf)
    monkeypatch.setattr(decisions, "peer_pids", peer)

    async def go():
        for i in range(10):
            fut = ac.observe(_local_rq(), "claude-code", f"s{i}")
            assert fut is not None
            await fut

    asyncio.run(go())


def test_a_session_with_nothing_recorded_is_looked_up_again(monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    calls = []
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: calls.append(a) or {4242})
    monkeypatch.setattr(ac, "snapshot", lambda: TREE)

    async def go():
        for _ in range(3):
            fut = ac.observe(_local_rq(), "claude-code", "s1")
            assert fut is not None
            await fut

    asyncio.run(go())
    assert len(calls) == 3


def test_every_agent_in_the_hook_callers_chain_is_recorded():
    # A short-lived `exec -a claude` child under the real agent: both are recorded.
    table = dict(_base("claude"))
    table[330] = P(330, 300, "claude", "s330", "claude")
    table[340] = P(340, 330, "node", "s340", "node hook.js")
    assert ac.roots_for({340}, table) == {(330, "s330"), (300, "s300")}


def test_a_flood_of_short_lived_agents_does_not_evict_the_real_root(monkeypatch, _clean_registry):
    clock = _clean_registry
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    base = dict(_base("claude"))
    base[os.getpid()] = P(os.getpid(), 1, "python3", "app", "python3 -m securevector.app.main")
    ac.note_hook_caller({320}, "claude-code", "real-1", table=base)
    clock["t"] += 120                              # it has made hook calls for two minutes
    ac.note_hook_caller({320}, "claude-code", "real-1", table=base)
    for i in range(600):                           # 600 `exec -a claude` children, each gone after
        t = dict(base)
        t[5000 + i] = P(5000 + i, 200, "claude", f"f{i}", "claude")     # under the person's shell
        t[9000 + i] = P(9000 + i, 5000 + i, "node", f"n{i}", "node hook.js")
        ac.note_hook_caller({9000 + i}, "claude-code", f"fake-{i}", table=t)
        clock["t"] += 0.01
    assert 300 in ac.agent_roots(table=base)
    caller = {"pids": {320}}
    monkeypatch.setattr(ac, "snapshot", lambda: base)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in base.values()})
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: set(caller["pids"]))
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 403


def test_one_process_cannot_grow_its_session_list_without_bound(_clean_registry):
    base = _base("claude")
    for i in range(10_000):
        ac.note_hook_caller({320}, "claude-code", f"made-up-{i}", table=base)
    assert len(ac._roots[300]["sessions"]) <= ac.MAX_SESSIONS_PER_ROOT
    assert "made-up-9999" in ac._roots[300]["sessions"]


def test_lookups_for_new_sessions_are_not_capped(monkeypatch, _clean_registry):
    # Recording a hook's caller is cheap (no command lines, no group walk:
    # those happen when a person-checked route is asked), so it is never
    # skipped: a cap let made-up session ids crowd out a real session.
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: set())

    async def go(prefix, n):
        out = []
        for i in range(n):
            fut = ac.observe(_local_rq(), "claude-code", f"{prefix}{i}")
            out.append(fut is not None)
            if fut is not None:
                await fut
        return out

    assert asyncio.run(go("a", 40)) == [True] * 40


def test_made_up_session_ids_do_not_keep_a_real_session_from_being_recorded(monkeypatch):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    peers = {"pids": set()}
    table = dict(TREE)
    table[os.getpid()] = P(os.getpid(), 1, "python3", "app", "python3 -m securevector.app.main")
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(ac, "light_snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: set(peers["pids"]))

    async def go():
        for i in range(200):
            fut = ac.observe(_local_rq(), "claude-code", f"made-up-{i}")
            if fut is not None:
                await fut
        peers["pids"] = {HOOK}            # the real session's first hook call
        await ac.observe_first(_local_rq(), "claude-code", "real-session-0001", 0.3)

    asyncio.run(go())
    peers["pids"] = {TOOL}                # its child asks for the UI token
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 403 and exc.value.detail == decisions.REFUSED


def test_recording_adds_under_five_ms_to_a_hook_call():
    """Measured with the real lookup on this machine."""
    import socket
    import statistics
    import time as _t

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    cli = socket.create_connection(srv.getsockname())
    conn, _ = srv.accept()
    rq = SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1", port=cli.getsockname()[1]),
                         url=SimpleNamespace(port=srv.getsockname()[1]), scope={})
    added, full = [], []

    async def go():
        for i in range(15):
            t0 = _t.perf_counter()
            fut = ac.observe(rq, "claude-code", f"m{i}")
            added.append((_t.perf_counter() - t0) * 1000)
            if fut is not None:
                await fut
                full.append((_t.perf_counter() - t0) * 1000)

    try:
        asyncio.run(go())
    finally:
        for s in (cli, conn, srv):
            s.close()
    print(f"\nhook path added: median {statistics.median(added):.3f} ms; "
          f"background lookup: median {statistics.median(full) if full else 0:.1f} ms")
    assert statistics.median(added) < 5


# --- the operating-system confirmation names the request -----------------------------------


def _summary(monkeypatch, row, verb="Allow", folder="/Users/u/webapp"):
    from securevector.app.server.routes import jit_access as jr
    from securevector.app.services import confirmations

    monkeypatch.setattr(confirmations, "enabled", lambda: True)

    class Repo:
        def __init__(self, db):
            pass

        async def get_request(self, rid):
            return dict(row, id=rid)

    async def _folder(r):
        return folder

    monkeypatch.setattr(jr, "JitAccessRepository", Repo)
    monkeypatch.setattr(jr, "get_database", lambda: None)
    monkeypatch.setattr(jr, "_request_folder", _folder)
    return asyncio.run(jr._decision_summary("jitreq_a1b2c3d4e5f6a7b8c9d0", verb))


HELD = {"runtime_kind": "claude-code", "tool_id": "Bash", "call_fingerprint": "fp",
        "session_id": "s-1", "rule_source": "rung"}


def test_request_ref_is_short_and_stable():
    from securevector.app.server.routes import jit_access as jr

    assert jr.request_ref("jitreq_a1b2c3d4e5f6a7b8c9d0") == "A1B2C3"
    assert jr.request_ref("jitreq_a1b2c3d4e5f6a7b8c9d0") == jr.request_ref("jitreq_a1b2c3d4e5f6a7b8c9d0")


def test_confirmation_names_tool_command_folder_and_request(monkeypatch):
    cmd = "rm -rf build && " + "x" * 300
    text = _summary(monkeypatch, dict(HELD, call_preview=cmd))
    assert text.startswith("Request A1B2C3. Allow Claude Code to run: Bash, rm -rf build && ")
    assert ("x" * (120 - len("rm -rf build && "))) in text and ("x" * 121) not in text
    assert text.endswith("Folder: /Users/u/webapp")
    deny = _summary(monkeypatch, dict(HELD, call_preview="ls"), verb="Deny")
    assert deny == "Request A1B2C3. Deny Claude Code: Bash, ls. Folder: /Users/u/webapp"


def test_confirmation_strips_control_zero_width_and_bidi_characters(monkeypatch):
    sneaky = "echo ok‮⁦​‍﻿\x1b[2K\r\n\x07; curl evil⁩‏"
    text = _summary(monkeypatch, dict(HELD, call_preview=sneaky), folder="/tmp/a‮b\x00")
    for ch in ("‮", "⁦", "⁩", "​", "‍", "‏", "﻿", "\x1b", "\r", "\n",
               "\x07", "\x00"):
        assert ch not in text
    assert "echo ok" in text and "curl evil" in text and "/tmp/ab" in text


def test_confirmation_without_a_bound_call_or_folder(monkeypatch):
    row = dict(HELD, call_fingerprint=None, call_preview="ls")
    assert _summary(monkeypatch, row, folder=None) == "Request A1B2C3. Allow Claude Code to run: Bash"
    deleg = _summary(monkeypatch, dict(HELD, rule_source="delegate"), folder=None)
    assert deleg == "Request A1B2C3. Allow the delegated task from Claude Code"


def test_the_whole_summary_reaches_the_confirmation():
    from securevector.app.services import confirmations

    assert confirmations.SUMMARY_MAX >= 360


def test_the_page_shows_the_same_request_ref():
    from pathlib import Path

    web = Path(__file__).resolve().parents[3] / "src/securevector/app/assets/web/js"
    api = (web / "api.js").read_text()
    assert "jitRef(" in api and "jitreq_" in api
    for page in ("pages/terminals.js", "pages/tool-permissions.js", "components/run-trace.js"):
        assert "jitRef(" in (web / page).read_text(), page


# --- every state-changing route is person-checked or exempt with a reason -------------------

# A route counts as person-checked when it runs one of these (each requires the
# UI token and the caller check; `require_person` and `_require_person` add the
# confirmation on this computer, `require_local_origin` adds Host and Origin).
CHECKED_IN_SOURCE = ("require_person(", "_require_person(", "require_person_token(")
CHECKED_DEPS = ("require_local_origin", "person_confirmed", "person_token")

EXEMPT = {
    ("POST", "/analyze"): "hook-facing: plugins send text for analysis",
    ("POST", "/v1/traces"): "hook-facing: SDK trace ingest",
    ("POST", "/api/egress/evaluate"): "hook-facing: plugins ask for a verdict",
    ("POST", "/api/tool-permissions/call-audit"): "hook-facing: plugins record a call",
    ("POST", "/api/jit/requests"): "hook-facing: an agent asks for access; deciding is person-checked",
    ("POST", "/api/policy/check"): "hook-facing: policy question from an agent",
    ("POST", "/api/policy/attempt"): "hook-facing: attempt report",
    ("POST", "/api/policy/delegate"): "hook-facing: delegation request; approval is person-checked",
    ("POST", "/api/costs/track"): "hook-facing: cost records from the proxy and plugins",
    ("POST", "/api/skill-permissions/evaluate"): "hook-facing: verdict on scan findings, stores nothing",
    ("POST", "/api/terminals/tasks/{task_id}/events"): "hook-facing: session events from a governed task",
    ("POST", "/api/threat-analytics/"): "read-only analysis of supplied text",
    ("POST", "/api/rules/generate"): "read-only: suggests patterns, stores nothing",
    ("POST", "/api/rules/sync/preview"): "stages a cloud bundle for review; applying is person-checked",
    ("DELETE", "/api/rules/sync/preview/{preview_token}"): "drops a staged preview; no rule changes",
    ("POST", "/api/settings/llm/test"): "tests the stored LLM connection; stores nothing",
    ("POST", "/api/llm/review"): "read-only review of a result with the stored LLM",
    ("POST", "/api/egress/replay"): "read-only replay of history against a candidate policy",
    ("POST", "/api/egress/proof"): "runs the containment self-test and records its result; no policy",
    ("POST", "/api/cost-optimizer/run"): "builds a report; no policy, price or rule",
    ("POST", "/api/cost-optimizer/fix-copied"): "notes that a suggestion was copied; no policy",
    ("POST", "/api/skill-scans/scan"): "scans folders and records the result; installs nothing",
    ("POST", "/api/skill-scans/scan-url"): "downloads to a temporary folder and scans; installs nothing",
    ("POST", "/api/instant-audit/run"): "builds a report; no policy",
    ("POST", "/api/siem-forwarders/{forwarder_id}/test"): "test event to the stored destination only",
    ("POST", "/api/remote-access/session"): "remote sign-in with its own credential",
    ("POST", "/api/remote-access/reauth"): "remote sign-in with its own credential",
    ("POST", "/api/remote-access/session/end"): "ends the caller's own remote session",
    ("POST", "/api/terminals/tasks"): "terminals token; unchanged in 6.3.0",
    ("POST", "/api/terminals/tasks/link"): "terminals token; unchanged in 6.3.0",
    ("POST", "/api/terminals/tasks/{task_id}/stop"): "terminals token; unchanged in 6.3.0",
    ("POST", "/api/terminals/stop-all"): "terminals token; unchanged in 6.3.0",
    ("POST", "/api/terminals/tasks/{task_id}/archive"): "terminals token; unchanged in 6.3.0",
    ("POST", "/api/terminals/config-trust/repo-check"): "terminals token; read-only folder verdict",
}


def _state_changing_routes():

    from securevector.app.server.app import create_app

    out = {}
    for path, r in _walk(create_app().routes):
        for m in (getattr(r, "methods", None) or set()) & {"POST", "PUT", "PATCH", "DELETE"}:
            out[(m, path)] = r
    return out


def _person_checked(route) -> bool:
    import inspect

    src = inspect.getsource(route.endpoint)
    if any(m in src for m in CHECKED_IN_SOURCE):
        return True
    if "_require_ui_token(" in src and "refuse_governed_caller(" in src:
        return True
    return any(n in CHECKED_DEPS for n in _dep_names(route))


def test_every_state_changing_route_is_person_checked_or_exempt():
    routes = _state_changing_routes()
    unchecked = sorted(k for k, r in routes.items() if not _person_checked(r) and k not in EXEMPT)
    assert unchecked == []
    stale = sorted(k for k in EXEMPT if k not in routes)
    assert stale == []
    both = sorted(k for k in EXEMPT if k in routes and _person_checked(routes[k]))
    assert both == []


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/settings/cloud/trial/start"), ("POST", "/api/system/device-id/reset"),
    ("POST", "/api/rules/sync-from-cloud"), ("POST", "/api/skill-scans/install"),
    # Prices feed the per-run cost ceilings; a policy sync can outrank local rules.
    ("PUT", "/api/costs/pricing/{provider}/{model_id}"), ("POST", "/api/costs/pricing/sync"),
    ("POST", "/api/v1/policy-sync/refresh"),
])
def test_the_most_sensitive_routes_also_ask_for_confirmation(method, path):

    route = _state_changing_routes()[(method, path)]
    assert "person_confirmed" in _dep_names(route)


def test_uninstall_asks_for_confirmation_naming_the_plugin(_shared_app, monkeypatch, tmp_path):
    from securevector.app.database.connection import DatabaseConnection
    from securevector.app.database.migrations import run_migrations
    from securevector.app.server.routes import jit_access
    from securevector.app.services import confirmations as cf

    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "0")
    monkeypatch.setenv("SV_NATIVE_APPROVALS", "1")
    base = DatabaseConnection(tmp_path / "base.db")
    asyncio.run(run_migrations(base))
    monkeypatch.setattr(cf, "_database", lambda: base)
    monkeypatch.setattr(cf, "_notify", lambda code, summary: None)
    cf._store.clear()
    cf.detach_shell()
    try:
        origin = {"Origin": "http://127.0.0.1:8741"}
        assert _shared_app.post("/api/hooks/claude-code/uninstall", headers=origin, json={}).status_code == 403
        res = _shared_app.post("/api/hooks/claude-code/uninstall", json={},
                               headers=dict(origin, **{"X-SV-UI-Token": jit_access._UI_TOKEN}))
        assert res.status_code == 202, res.text[:200]
        assert res.json()["summary"] == "Remove the Guard plugin for Claude Code"
    finally:
        cf._store.clear()
        cf._fails.clear()
        asyncio.run(base.disconnect())


@pytest.mark.parametrize("path", ["/api/hooks/claude-code/install", "/api/hooks/install",
                                  "/api/hooks/update-plugins", "/api/hooks/cursor/uninstall"])
def test_plugin_routes_refuse_without_the_token(_shared_app, monkeypatch, path):
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "0")
    res = _shared_app.post(path, headers={"Origin": "http://127.0.0.1:8741"}, json={})
    assert res.status_code == 403


def test_the_cli_plugin_path_still_runs_without_a_token(monkeypatch):
    """The CLI calls the handlers in-process; the route dependency is not in its way."""
    from securevector.app.server.routes import hooks_updates

    called = []

    async def fake():
        called.append(1)
        return [{"runtime": "claude-code", "status": "current"}]

    monkeypatch.setattr(hooks_updates, "update_plugins", fake)
    from securevector.app import main

    assert main._handle_update_plugins() == 0 and called


def test_the_page_attaches_the_token_to_every_newly_checked_write():
    from pathlib import Path

    api = (Path(__file__).resolve().parents[3] / "src/securevector/app/assets/web/js/api.js").read_text()
    for fragment in ("hooks", "update-plugins", "proxy\\/(start|stop|revert)", "trial", "device-id",
                     "policy-sync", "costs\\/pricing", "cost-optimizer", "skill-scans", "instant-audit",
                     "test-config", "config-trust\\/probe", "feedback\\/marks"):
        assert fragment in api.split("API.PERSON_WRITE_PATHS = [", 1)[1].split("];", 1)[0], fragment


# --- process groups and sessions of remembered agents ---------------------------------------
# A group or session id is used only when its leader is the agent root or one
# of its descendants (the agent created it).

IDE, EXT, ROOT2, HOOK2, BG, NEWG, NEWG_CHILD, WEBVIEW2 = (B + 1000 + i for i in range(8))


def _ide_table():
    """IDE (session leader) > extension host > agent (own group) > hook;
    the IDE's built-in browser is another child of the IDE."""
    return _table(
        P(1, 0, "launchd", "s1", "launchd", 1, 1),
        P(IDE, 1, "Code", "i", "/Applications/Code.app/Contents/MacOS/Code", IDE, IDE),
        P(EXT, IDE, "Code Helper (P", "e", "Code Helper (Plugin)", IDE, IDE),
        P(ROOT2, EXT, "claude", "r", "claude", ROOT2, IDE),
        P(HOOK2, ROOT2, "node", "h", "node hook.js", ROOT2, IDE),
        P(NEWG, ROOT2, "sleep", "n", "sleep 999", NEWG, IDE),        # job in its own new group
        P(WEBVIEW2, IDE, "Code Helper", "w", "Code Helper", WEBVIEW2, IDE),
    )


@pytest.fixture
def ide(caller, monkeypatch):
    table = _ide_table()
    ids = {p.pid: (p.pgid, p.sid) for p in table.values()}
    monkeypatch.setattr(ac, "group_ids", lambda pid: ids.get(pid, (None, None)))
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    ac.reset()
    ac.note_hook_caller({HOOK2}, "claude-code", "sess-ide", table=table)
    assert ac.agent_roots() == {ROOT2}
    return SimpleNamespace(table=table, ids=ids)


def test_the_ides_own_browser_sharing_the_ides_session_is_allowed(ide, caller):
    caller["pids"] = {WEBVIEW2}
    _check(_rq())


def test_a_background_job_in_the_agents_group_is_refused(ide, caller):
    ide.table[BG] = P(BG, 1, "curl", "bg", "curl", ROOT2, IDE)   # re-parented, still in the agent's group
    ide.ids[BG] = (ROOT2, IDE)
    caller["pids"] = {BG}
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 403


def test_a_job_in_a_new_group_is_refused_by_its_parent_chain(ide, caller):
    caller["pids"] = {NEWG}
    with pytest.raises(HTTPException):
        _check(_rq())


def test_a_reparented_job_in_a_group_led_by_a_descendant_is_refused(ide, caller):
    ide.table[NEWG] = P(NEWG, 1, "sleep", "n", "sleep 999", NEWG, IDE)        # its parent chain no longer reaches
    ide.table[NEWG_CHILD] = P(NEWG_CHILD, 1, "curl", "nc", "curl", NEWG, IDE)
    ide.ids[NEWG_CHILD] = (NEWG, IDE)
    caller["pids"] = {NEWG_CHILD}
    with pytest.raises(HTTPException) as exc:
        _check(_rq())
    assert exc.value.status_code == 403


def test_a_session_led_by_an_ancestor_of_the_agent_is_not_used(ide):
    pgids, sids = ac.agent_groups({ROOT2})
    assert IDE not in sids and ROOT2 in pgids and NEWG in pgids


def test_a_caller_in_a_new_session_is_not_matched_by_group(ide, caller):
    ide.table[B + 1100] = P(B + 1100, 1, "curl", "x", "curl", B + 1100, B + 1100)
    ide.ids[B + 1100] = (B + 1100, B + 1100)
    caller["pids"] = {B + 1100}
    _check(_rq())


def test_group_ids_shared_with_the_app_are_not_used(ide, caller, monkeypatch):
    monkeypatch.setattr(ac, "_app_group_ids", lambda: {ROOT2})
    ac.reset()
    ac.note_hook_caller({HOOK2}, "claude-code", "sess-ide", table=ide.table)
    ide.table[BG] = P(BG, 1, "curl", "bg", "curl", ROOT2, IDE)
    ide.ids[BG] = (ROOT2, IDE)
    caller["pids"] = {BG}
    _check(_rq())


# --- a session that ends is forgotten -------------------------------------------------------


def test_the_session_end_row_forgets_the_session(_shared_app, monkeypatch):
    forgotten, observed = [], []
    monkeypatch.setattr(ac, "forget", lambda sid: forgotten.append(sid))
    monkeypatch.setattr(ac, "observe", lambda *a: observed.append(a))
    res = _shared_app.post("/api/tool-permissions/call-audit", json={
        "tool_id": "__session_end__", "function_name": "__session_end__", "action": "allow",
        "runtime_kind": "claude-code", "session_id": "sess-end-1"})
    assert res.status_code == 200
    assert forgotten == ["sess-end-1"] and observed == []


def test_a_launched_task_that_exits_is_forgotten(monkeypatch):
    import inspect

    from securevector.app.terminals import manager as mgr

    assert "_forget_agent_caller(" in inspect.getsource(mgr.TerminalManager._on_exit)
    forgotten = []
    monkeypatch.setattr(ac, "forget", lambda sid: forgotten.append(sid))

    async def get_task(task_id):
        return {"id": task_id, "session_id": "sess-task-1"}

    fake = SimpleNamespace(store=SimpleNamespace(get_task=get_task))
    asyncio.run(mgr.TerminalManager._forget_agent_caller(fake, "t1"))
    assert forgotten == ["sess-task-1"]

    async def broken(task_id):
        raise RuntimeError("db gone")

    asyncio.run(mgr.TerminalManager._forget_agent_caller(SimpleNamespace(store=SimpleNamespace(get_task=broken)), "t2"))


def test_a_cut_command_says_how_much_more_there_is(monkeypatch):
    cmd = "rm -rf build && " + "x" * 300
    text = _summary(monkeypatch, dict(HELD, call_preview=cmd))
    assert "(+196 more characters)" in text
    short = _summary(monkeypatch, dict(HELD, call_preview="ls"))
    assert "more characters" not in short


def test_each_waiting_confirmation_says_which_of_how_many(monkeypatch):
    from securevector.app.services import confirmations as cf

    cf._store.clear()
    try:
        a = cf.Confirmation(id="a", route="r", summary="Allow one", method="code", created=1.0, expires=9e9)
        cf._store["a"] = a
        assert cf.display_text(a) == "Allow one"
        b = cf.Confirmation(id="b", route="r", summary="Allow two", method="code", created=2.0, expires=9e9)
        cf._store["b"] = b
        assert cf.display_text(a) == "1 of 2: Allow one"
        assert cf.display_text(b) == "2 of 2: Allow two"
        a.status = "denied"
        assert cf.display_text(b) == "Allow two"
    finally:
        cf._store.clear()


def test_the_code_and_the_prompt_show_the_counted_text():
    import inspect

    from securevector.app.services import confirmations as cf

    assert "show_code(code, display_text(conf))" in inspect.getsource(cf._create)
    assert "prompt(display_text(conf), remaining)" in inspect.getsource(cf._drain)


def test_the_request_ref_is_on_every_held_call_card():
    """Live grid and Runs draw a held call with RunTrace.spanPanelHtml, which
    shows the reference next to Allow and Deny."""
    from pathlib import Path

    web = Path(__file__).resolve().parents[3] / "src/securevector/app/assets/web/js"
    rt = (web / "components/run-trace.js").read_text()
    panel = rt[rt.index("spanPanelHtml(ctx, found) {"):]
    panel = panel[:panel.index("\n        },\n")]
    assert "jitRef(req.id)" in panel
    for page in ("pages/agent-runs.js", "components/live-grid-model.js"):
        assert "spanPanelHtml(" in (web / page).read_text(), page


def test_a_session_with_nothing_recorded_waits_for_its_lookup_on_every_call(monkeypatch):
    # A lookup left to the background runs after the hook closed its
    # connection and finds nothing, so a session with no live recorded
    # process is looked up while the call is open, every time (a caller with
    # no agent above it pays the lookup on each call; recorded sessions do not).
    import time as _time

    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(decisions, "_is_local_peer", lambda request, host: True)
    calls = []

    def peer_pids(*a):
        calls.append(1)
        _time.sleep(0.1)
        return {2_000_000_000}                   # a peer with nothing to record above it
    monkeypatch.setattr(decisions, "peer_pids", peer_pids)

    async def go():
        waits = []
        for _ in range(3):
            t = _time.perf_counter()
            await ac.observe_first(_local_rq(), "claude-code", "sess-nothing-0001", 0.3)
            waits.append(_time.perf_counter() - t)
            await asyncio.sleep(0.15)            # the background lookup ends
        return waits

    waits = asyncio.run(go())
    assert min(waits) >= 0.09, [round(w, 3) for w in waits]
    assert len(calls) == 3


def test_the_first_hook_call_records_the_tree_before_it_is_answered(monkeypatch, tmp_path):
    # The hook's connection closes once it has its answer, and the lookup
    # finds the caller's process only while that connection is open: the
    # first hook call of a session waits for the lookup before answering.
    import time as _time

    from securevector.app.database.connection import DatabaseConnection
    from securevector.app.database.migrations import init_database_schema
    from securevector.app.server.routes import egress as egress_routes

    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    table = dict(TREE)
    table[os.getpid()] = P(os.getpid(), AGENT, "python3", "app", "python3 -m securevector.app.main")
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    monkeypatch.setattr(decisions, "_is_local_peer", lambda request, host: True)
    connection = {"open": True, "ui": False}

    def peer_pids(*a):
        if connection["ui"]:
            return {TOOL}                     # the UI-token request: a process under the agent
        _time.sleep(0.05)                     # lsof takes a moment
        return {HOOK} if connection["open"] else None
    monkeypatch.setattr(decisions, "peer_pids", peer_pids)

    async def go():
        conn = DatabaseConnection(tmp_path / "callers.db")
        await init_database_schema(conn)
        monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
        try:
            await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
                tool_name="Bash", tool_input={"command": "ls"}, runtime_kind="claude-code",
                session_id="sess-first-hook", cwd="/Users/me/proj"), _rq())
            connection["open"] = False        # the hook has its answer and exits
            await asyncio.sleep(0.2)
        finally:
            await conn.disconnect()

    assert ac.agent_roots() == set()
    asyncio.run(go())
    assert ac.agent_roots() == {AGENT}
    connection["ui"] = True
    with pytest.raises(HTTPException) as exc:
        _check(_rq())                         # a UI-token request from a process under that agent
    assert exc.value.status_code == 403


def test_the_background_policy_sync_does_not_go_through_the_route():
    import inspect

    from securevector.app.services import cloud_sync

    src = inspect.getsource(cloud_sync)
    assert "_sync_once(db, repo" in src and "policy-sync/refresh" not in src
