"""A small allowed call through a real local server answers in a few ms
(routes/egress.py). An evaluate call once took about 30 ms however small,
from a fixed wait in its path, while /health took 0.5 ms."""

import http.client
import json
import socket
import statistics
import threading
import time

import pytest

from securevector.app.utils import instance_lock


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(tmp_path, monkeypatch):
    import uvicorn

    from securevector.app.server.app import create_app

    d = tmp_path / "data"
    d.mkdir()
    monkeypatch.setattr(instance_lock, "_data_dir", lambda: d)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(create_app(port=port), host="127.0.0.1", port=port,
                                        log_level="warning", lifespan="on"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    end = time.monotonic() + 30
    while not srv.started and time.monotonic() < end:
        time.sleep(0.05)
    assert srv.started
    yield port
    srv.should_exit = True
    thread.join(30)
    instance_lock.release()
    from securevector.app.services import agent_callers

    agent_callers.reset()        # what the hook calls recorded stays with this test


def test_a_small_allowed_call_is_answered_in_a_few_ms(server):
    body = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}, "runtime_kind": "claude-code",
                       "session_id": "sess-latency-0001", "cwd": "/tmp"})
    conn = http.client.HTTPConnection("127.0.0.1", server, timeout=10)

    def one():
        t = time.perf_counter()
        conn.request("POST", "/api/egress/evaluate", body=body, headers={"content-type": "application/json"})
        res = conn.getresponse()
        out = json.loads(res.read())
        assert res.status == 200 and out["action"] == "allow", out
        return (time.perf_counter() - t) * 1000

    for _ in range(5):
        one()
    rounds = []
    for _ in range(3):
        times = sorted(one() for _ in range(40))
        rounds.append((statistics.median(times), times[int(len(times) * 0.95) - 1]))
    p50, p95 = min(rounds)
    assert p50 <= 5.0 and p95 <= 15.0, [tuple(round(x, 1) for x in r) for r in rounds]


_CLIENT = r"""
import http.client, json, statistics, sys, time
port = int(sys.argv[1])
body = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}, "runtime_kind": "claude-code",
                   "session_id": "sess-latency-out-0001", "cwd": "/tmp"})
def one():
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)   # a hook opens one per call
    t = time.perf_counter()
    conn.request("POST", "/api/egress/evaluate", body=body, headers={"content-type": "application/json"})
    res = conn.getresponse()
    out = json.loads(res.read())
    dt = (time.perf_counter() - t) * 1000
    conn.close()
    assert res.status == 200 and out["action"] == "allow", out
    return dt
first = one()
for _ in range(5):
    one()
rounds = []
for _ in range(3):
    times = sorted(one() for _ in range(40))
    rounds.append((statistics.median(times), times[int(len(times) * 0.95) - 1]))
print(json.dumps({"first": first, "rounds": rounds}))
"""


def test_a_small_call_from_another_process_is_answered_in_a_few_ms(server, monkeypatch):
    # A hook is another process: its first call is looked up while its
    # connection is open, later calls of the same live process are not.
    import subprocess
    import sys

    monkeypatch.setenv("SV_DECISION_PEER_CHECK", "1")
    # Started through a launcher process that stays its parent, as an agent
    # starts its hook (agent > hook): a direct child of this process would be
    # the app's own child, which is never recorded.
    launcher = "import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:]).returncode)"
    out = subprocess.run([sys.executable, "-c", launcher, sys.executable, "-c", _CLIENT, str(server)],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    res = json.loads(out.stdout.strip().splitlines()[-1])
    p50, p95 = min(res["rounds"])
    print("first %.1f ms, rounds %s" % (res["first"], res["rounds"]))
    assert p50 <= 5.0 and p95 <= 15.0, res
