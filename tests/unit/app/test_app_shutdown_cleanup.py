"""App shutdown leaves no threads or processes behind (server/app.py lifespan).

Each start of the app warms the large-input worker processes and its first
evaluated call starts the evaluation worker loops and their database
connections. Shutdown stops all of them, so starting and stopping the app
many times in one process (tests, a restart) returns the thread and child
process counts to where they were.
"""

import os
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from securevector.app.services import heavy_compute
from securevector.app.utils import instance_lock


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir()
    monkeypatch.setattr(instance_lock, "_data_dir", lambda: d)
    monkeypatch.setattr(heavy_compute, "POOL_SIZE", 2)
    yield d
    instance_lock.release()


def _children() -> list:
    """This process's children, without the ps itself and Python's
    multiprocessing resource tracker (one per process, started by the
    first worker pool and kept on purpose)."""
    out = subprocess.run(["/bin/ps", "-A", "-o", "ppid=,command="], capture_output=True, text=True,
                         timeout=5).stdout
    me = str(os.getpid())
    return [line for line in out.splitlines()
            if line.split(None, 1)[0] == me and "/bin/ps" not in line and "resource_tracker" not in line]


def _settle(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end and not cond():
        time.sleep(0.05)
    return cond()


def test_fifty_app_starts_and_stops_leave_no_threads_or_processes(data_dir):
    from securevector.app.server.app import create_app

    heavy_compute.shutdown()
    base_threads, base_children = threading.active_count(), _children()
    for i in range(50):
        with TestClient(create_app()) as client:
            res = client.post("/api/egress/evaluate", json={
                "tool_name": "Bash", "tool_input": {"command": f"ls #{i}"},
                "runtime_kind": "claude-code", "session_id": "sess-shutdown-0001"})
            assert res.status_code == 200
    assert _settle(lambda: threading.active_count() <= base_threads + 2), \
        (base_threads, threading.active_count(), sorted({t.name for t in threading.enumerate()})[:20])
    assert _settle(lambda: len(_children()) <= len(base_children)), (base_children, _children())
