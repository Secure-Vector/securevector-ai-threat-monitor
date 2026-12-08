"""How much slower this machine is than the one the time limits were set on.

Tests that hold a piece of work to a time limit were measured on a
development laptop. A shared CI runner does the same work several times
slower, so those tests multiply their limit by ``factor()``. On a machine
as fast as the reference the factor is 1 and the limits are unchanged.
"""

import os
import re
import time

# Best-of-five time of ``_work`` on the reference machine, in seconds.
REFERENCE_S = 0.030
# A slower machine also varies more from run to run.
HEADROOM = 1.5
MAX_FACTOR = 10.0
CI_FLOOR = 4.0

_cached = None
_WORD = re.compile(r"[a-z]+=\d+")


def _work() -> int:
    """Plain interpreter work of the kind the measured code does: a loop,
    string building, splitting and a simple pattern."""
    total = 0
    for i in range(240_000):
        total += i * i % 7
    text = " ".join(f"word{i}=1" for i in range(120_000))
    total += len(text.split())
    total += len(_WORD.findall(text))
    return total


def measure() -> float:
    best = float("inf")
    for _ in range(5):
        start = time.perf_counter()
        _work()
        best = min(best, time.perf_counter() - start)
    return best


def factor() -> float:
    global _cached
    if _cached is None:
        forced = os.environ.get("SV_TEST_SPEED_FACTOR")
        if forced:  # to try the slow-machine path on a fast one
            _cached = float(forced)
            return _cached
        ratio = measure() / REFERENCE_S
        _cached = 1.0 if ratio <= 1.2 else min(MAX_FACTOR, ratio * HEADROOM)
        if os.environ.get("CI"):
            # A shared runner is slower still while other jobs run beside it.
            _cached = max(_cached, CI_FLOOR)
    return _cached
