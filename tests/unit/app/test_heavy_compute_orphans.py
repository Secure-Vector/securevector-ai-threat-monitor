"""The large-input worker processes end when the app's process ends, even
when it is killed (services/heavy_compute.py). Before, every app or test
run that was killed (or that started the app in a child process and
stopped it) left its workers running under launchd: 311 were found after
one day of test runs.
"""

import os
import signal
import subprocess
import sys
import time

CHILD = r"""
import sys
from securevector.app.services import heavy_compute as hc
hc.POOL_SIZE = 2
hc.warm()
assert hc.wait_warm(60.0)
print(" ".join(str(p) for p in hc.pool()._processes), flush=True)
sys.stdin.read()
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_workers_end_when_the_app_process_is_killed():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    proc = subprocess.Popen([sys.executable, "-c", CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True, env=env)
    workers = []
    try:
        workers = [int(p) for p in proc.stdout.readline().split()]
        assert len(workers) == 2, workers
        proc.send_signal(signal.SIGKILL)
        proc.wait(10)
        end = time.monotonic() + 10
        while time.monotonic() < end and any(_alive(p) for p in workers):
            time.sleep(0.1)
        assert not any(_alive(p) for p in workers), workers
    finally:
        if proc.poll() is None:
            proc.kill()
        for p in workers:
            if _alive(p):
                os.kill(p, signal.SIGKILL)
