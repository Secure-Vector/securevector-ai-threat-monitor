"""The large-input worker processes start warm (services/heavy_compute.py).

A worker that has only imported the modules is still cold: the first large
call it reads pays for the rule tables and caches it builds on first use,
which alone can pass the route's 250 ms. Each worker therefore reads a
representative large call when it starts, so the first real one is as fast
as the next.
"""

import concurrent.futures
import time

from securevector.app.services import heavy_compute as hc

PATHS = " ".join(f"src/pkg/mod_{i}.py" for i in range(8000))


def _decide(k):
    return hc.pool().submit(hc.decide_part, "Bash", {"command": f"git add {PATHS} first{k}"}, "/Users/me/proj",
                            "/Users/me", "claude-code", [], 8741, True)


def test_every_worker_is_warm_before_its_first_large_call():
    hc.shutdown()
    try:
        hc.warm()
        assert hc.wait_warm(30.0)
        rounds = []
        for r in range(3):
            t = time.perf_counter()
            futures = [_decide(f"{r}-{k}") for k in range(hc.POOL_SIZE)]
            concurrent.futures.wait(futures)
            rounds.append(time.perf_counter() - t)
            assert all(f.result()[0] is None for f in futures)
        # Every process reported its warm-up read done (wait_warm checks
        # each one), and the first round (each process's first large call)
        # is not the cold one: a cold process took about three times as
        # long. The margin allows for a loaded machine.
        assert rounds[0] < 2 * min(rounds[1:]), [round(x, 3) for x in rounds]
    finally:
        hc.shutdown()


def test_warm_never_raises_and_a_busy_pool_says_so():
    hc.shutdown()
    try:
        hc.warm()
        # One slot per session (test_heavy_compute_recovery.py), two in all.
        assert hc.take("a") and hc.take("b")
        assert not hc.take("c")
        hc.give("a")
        hc.give("b")
    finally:
        hc.shutdown()
