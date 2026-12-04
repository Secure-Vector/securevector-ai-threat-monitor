"""Ctrl+C stops the app cleanly (main.py, services/heavy_compute.py,
server/app.py).

- SIGINT to the app's pid alone stops it within a few seconds, releases the
  data-folder lock and leaves no child process.
- SIGINT to the whole process group (Ctrl+C in a terminal) prints no
  traceback: the large-input workers ignore it and are stopped by the app.
- A second server started with the lifespan off is refused with the same
  one plain line as a normal second start, not a traceback.
"""

import http.client
import os
import signal
import socket
import subprocess
import sys
import time

import pytest


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _env(home):
    env = dict(os.environ, HOME=str(home), PYTHONPATH=os.pathsep.join(p for p in sys.path if p),
               SV_NATIVE_APPROVALS="0")
    env.pop("SV_PROXY_PORT", None)
    return env


def _start(home, port, new_session=False):
    proc = subprocess.Popen([sys.executable, "-m", "securevector.app.main", "--web", "--port", str(port)],
                            env=_env(home), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            start_new_session=new_session)
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/health")
            if c.getresponse().status == 200:
                break
        except OSError:
            time.sleep(0.2)
    else:
        proc.kill()
        pytest.fail("app did not start: " + (proc.stdout.read() if proc.stdout else ""))
    time.sleep(3)          # the large-input workers have started
    return proc


def _children(pid) -> list:
    out = subprocess.run(["/bin/ps", "-A", "-o", "pid=,ppid=,command="], capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if line.split()[1] == str(pid)]


def _stop_hard(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait(10)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_sigint_to_the_app_pid_stops_it_within_five_seconds(tmp_path):
    proc = _start(tmp_path, _free_port())
    pid = proc.pid
    try:
        proc.send_signal(signal.SIGINT)
        code = proc.wait(5)
        assert code in (0, 130, -signal.SIGINT), code
        time.sleep(1)
        assert _children(pid) == []
        from securevector.app.utils import instance_lock

        for lock in tmp_path.rglob(instance_lock.LOCK_FILENAME):
            assert instance_lock.holder(lock.parent) is None, lock      # free for the next start
    finally:
        _stop_hard(proc)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_ctrl_c_to_the_process_group_prints_no_traceback(tmp_path):
    proc = _start(tmp_path, _free_port(), new_session=True)
    try:
        os.killpg(proc.pid, signal.SIGINT)
        proc.wait(10)
        out = proc.stdout.read()
        assert "Traceback" not in out and "KeyboardInterrupt" not in out, out[-2000:]
    finally:
        _stop_hard(proc)


def test_a_second_server_with_the_lifespan_off_is_refused_in_one_line(tmp_path):
    port = _free_port()
    first = _start(tmp_path, port)
    try:
        second = subprocess.run(
            [sys.executable, "-m", "uvicorn", "--factory", "securevector.app.server.app:create_app",
             "--lifespan", "off", "--port", str(_free_port())],
            env=_env(tmp_path), capture_output=True, text=True, timeout=60)
        out = second.stdout + second.stderr
        assert second.returncode != 0
        assert "Traceback" not in out, out[-2000:]
        assert "SecureVector is already running on port" in out, out[-500:]
    finally:
        first.send_signal(signal.SIGTERM)
        try:
            first.wait(10)
        finally:
            _stop_hard(first)
