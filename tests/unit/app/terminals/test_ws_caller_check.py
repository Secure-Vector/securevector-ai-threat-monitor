"""The live terminal connection runs the caller check before it accepts:
a peer inside a governed agent process tree (a remembered agent, or a task
the app launched) is closed with 1008 and one row on the task's trail; the
person's browser or desktop shell is unaffected, and when the peer cannot
be looked up the connection behaves as before (accepted)."""

import asyncio
import os
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from securevector.app.services import agent_callers as ac
from securevector.app.services import decisions
from tests.unit.app.terminals.test_ws import ORIGIN, WS_HEADERS, _b64, env  # noqa: F401 - fixture
from tests.unit.app.test_agent_callers import AGENT, BROWSER, HOOK, TASK, TASK_CHILD, TOOL, TREE, P

PEER = ("127.0.0.1", 50123)


@pytest.fixture
def peer(monkeypatch):
    """The connection's peer is `peer["pids"]`; the agent above HOOK is remembered."""
    ac.reset()
    state = {"pids": {TOOL}}
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    table = dict(TREE)
    table[os.getpid()] = P(os.getpid(), 1, "python3", "app", "python3 -m securevector.app.main")
    monkeypatch.setattr(ac, "snapshot", lambda: table)
    monkeypatch.setattr(decisions, "_ppid_map", lambda: {p.pid: p.ppid for p in table.values()})
    monkeypatch.setattr(decisions, "peer_pids", lambda *a: None if state["pids"] is None else set(state["pids"]))
    ac.note_hook_caller({HOOK}, "claude-code", "sess-1", table=table)
    assert ac.agent_roots() == {AGENT}
    yield state
    ac.reset()


def _local(client):
    """The same app, reached from a loopback peer (as a local process is)."""
    return TestClient(client.app, base_url=ORIGIN, client=PEER)


def _events(manager, tid):
    return [e["kind"] for e in asyncio.run(manager.store.list_events(tid))]


def _refused(client, tid):
    with pytest.raises(WebSocketDisconnect) as exc:
        with _local(client).websocket_connect(f"/api/terminals/tasks/{tid}/ws", headers=WS_HEADERS) as ws:
            ws.receive_json()
    return exc.value.code


def test_a_peer_inside_a_remembered_agent_tree_is_refused(env, peer):
    client, manager, host, tid = env
    assert _refused(client, tid) == 1008
    kinds = _events(manager, tid)
    assert kinds.count("attach_refused") == 1
    assert "attach" not in kinds


def test_a_peer_inside_a_launched_tasks_own_tree_is_refused(env, peer, monkeypatch):
    client, manager, host, tid = env
    ac.reset()  # no remembered agent: only the launched task's tree counts
    monkeypatch.setattr(host, "list", lambda: [SimpleNamespace(task_id=tid, pid=TASK, alive=True)])
    peer["pids"] = {TASK_CHILD}
    assert _refused(client, tid) == 1008
    assert _events(manager, tid).count("attach_refused") == 1


def test_the_persons_browser_is_accepted(env, peer):
    client, manager, host, tid = env
    peer["pids"] = {BROWSER}
    with _local(client).websocket_connect(f"/api/terminals/tasks/{tid}/ws", headers=WS_HEADERS) as ws:
        assert ws.receive_json()["t"] == "replay"
        ws.close()
    assert "attach_refused" not in _events(manager, tid)


@pytest.mark.parametrize("pids", [None, set()])
def test_a_failed_lookup_while_an_agent_runs_is_refused(env, peer, pids):
    client, manager, host, tid = env
    peer["pids"] = pids
    assert _refused(client, tid) == 1008
    assert _events(manager, tid).count("attach_refused") == 1


@pytest.mark.parametrize("pids", [None, set()])
def test_a_failed_lookup_with_no_governed_roots_is_accepted_as_today(env, peer, pids):
    client, manager, host, tid = env
    ac.reset()
    peer["pids"] = pids
    with _local(client).websocket_connect(f"/api/terminals/tasks/{tid}/ws", headers=WS_HEADERS) as ws:
        assert ws.receive_json()["t"] == "replay"
        ws.close()
    assert "attach_refused" not in _events(manager, tid)


def test_at_most_one_refusal_row_per_task_per_minute(env, peer, monkeypatch):
    from securevector.app.terminals import routes

    client, manager, host, tid = env
    clock = {"t": 5000.0}
    monkeypatch.setattr(routes, "_refusal_clock", lambda: clock["t"])
    assert _refused(client, tid) == 1008
    assert _refused(client, tid) == 1008
    assert _events(manager, tid).count("attach_refused") == 1
    clock["t"] += 61
    assert _refused(client, tid) == 1008
    assert _events(manager, tid).count("attach_refused") == 2


def test_linux_without_proc_or_helpers_answers_at_once(env, monkeypatch):
    """Linux as a CI runner may present it: /proc gives nothing this test
    can use, and any helper program would hang. With no agent recorded the
    connection is accepted as before, within seconds, and no program runs."""
    import subprocess
    import time

    client, manager, host, tid = env
    ac.reset()
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    monkeypatch.setattr(decisions.sys, "platform", "linux")
    monkeypatch.setattr(ac.sys, "platform", "linux")
    real_listdir, real_open = os.listdir, open

    def no_proc_listdir(path="."):
        if str(path).startswith("/proc"):
            raise FileNotFoundError(path)
        return real_listdir(path)

    def no_proc_open(path, *a, **k):
        if str(path).startswith("/proc"):
            raise FileNotFoundError(path)
        return real_open(path, *a, **k)

    def hanging_run(*a, **k):
        time.sleep(60)

    monkeypatch.setattr(os, "listdir", no_proc_listdir)
    monkeypatch.setattr("builtins.open", no_proc_open)
    monkeypatch.setattr(subprocess, "run", hanging_run)
    monkeypatch.setattr(subprocess, "check_output", hanging_run)
    start = time.monotonic()
    with _local(client).websocket_connect(f"/api/terminals/tasks/{tid}/ws", headers=WS_HEADERS) as ws:
        assert ws.receive_json()["t"] == "replay"
        ws.close()
    assert time.monotonic() - start < 5
    assert "attach_refused" not in _events(manager, tid)


def test_lookup_off_is_accepted_as_today(env, peer, monkeypatch):
    client, manager, host, tid = env
    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "0")
    with _local(client).websocket_connect(f"/api/terminals/tasks/{tid}/ws", headers=WS_HEADERS) as ws:
        assert ws.receive_json()["t"] == "replay"
        ws.close()
