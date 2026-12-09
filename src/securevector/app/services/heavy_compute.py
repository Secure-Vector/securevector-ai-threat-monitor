"""
Reading a large tool call in worker processes.

A call with a large input (thousands of paths, a long script) takes tens to
hundreds of milliseconds of pure Python to read. In the app's own process
that time holds the interpreter lock, so every other call waits behind it
and can miss the plugins' 400 ms limit. Large inputs are read here instead,
in a small pool of processes, in two parts that run side by side:

- ``decide_part``: the action rules' decision and the files the call
  downloads.
- ``outbound_part``: the outbound rules' evaluation and the input-sized part
  of the sequence-rule note.

Both are pure functions of their arguments (plus the file system), so the
answers are the same as in the app's process. Small calls never come here:
starting the work costs a few milliseconds.
"""

from __future__ import annotations

import concurrent.futures
import multiprocessing
import sys
import threading
import time
from typing import Any, Collection, Optional

HEAVY_CHARS = 16 * 1024      # inputs larger than this are read in the pool
POOL_SIZE = 4                # two large calls at once, each in two parts

_pool: Optional[concurrent.futures.ProcessPoolExecutor] = None
_pool_lock = threading.Lock()
_busy = {"n": 0}
_holders: dict = {}          # session -> large calls it has in the pool (at most one)
_PACK: dict = {}
_warming: list = []
_rebuild = {"thread": None, "next_try": 0.0, "backoff": 1.0}
REBUILD_BACKOFF_MAX_S = 60.0


def frozen() -> bool:
    """A frozen build (PyInstaller): no worker processes at all. With the
    spawn start method each worker would start the frozen app's executable,
    so large inputs are read in the app's process instead (under the same
    deadline: they may be held more often under load)."""
    return bool(getattr(sys, "frozen", False))


_SPAWN_LOCK = threading.Lock()


def _new_pool() -> concurrent.futures.ProcessPoolExecutor:
    """A pool whose processes all start (and warm) now. A spawned worker is
    told nothing about the app's main script, so it never runs that
    script's top-level code (a script without a ``__main__`` guard would
    otherwise run again in every worker). Its target, this module, starts
    nothing on import."""
    import multiprocessing.spawn as mp_spawn

    p = concurrent.futures.ProcessPoolExecutor(
        max_workers=POOL_SIZE, mp_context=multiprocessing.get_context("spawn"), initializer=_warm_worker)
    real = mp_spawn.get_preparation_data

    def preparation(name):
        data = real(name)
        data.pop("init_main_from_path", None)
        data.pop("init_main_from_name", None)
        return data

    with _SPAWN_LOCK:
        mp_spawn.get_preparation_data = preparation
        try:
            # Processes are started by these submits, in this thread.
            _warming[:] = [p.submit(_noop) for _ in range(POOL_SIZE)]
        finally:
            mp_spawn.get_preparation_data = real
    return p


def pool() -> concurrent.futures.ProcessPoolExecutor:
    global _pool
    if frozen():
        raise RuntimeError("no worker processes in a frozen build")
    with _pool_lock:
        if _pool is None:
            _pool = _new_pool()
        return _pool


def warm() -> None:
    """Start the processes ahead of the first large call. Never raises."""
    if frozen():
        return
    try:
        pool()
    except Exception:  # noqa: BLE001 - the first large call starts them instead
        pass


def _broken(p) -> bool:
    return bool(getattr(p, "_broken", False))


def _rebuild_now() -> None:
    """Replace a broken pool (a worker was killed). One rebuild at a time;
    repeated failures wait longer between tries (up to a minute)."""
    global _pool
    with _pool_lock:
        old = _pool
        _pool = None
        _warming.clear()
    if old is not None:
        try:
            old.shutdown(wait=False, cancel_futures=True)
        except Exception:  # noqa: BLE001 - it is broken already
            pass
    ok = False
    try:
        pool()
        ok = wait_warm(60.0)
    except Exception:  # noqa: BLE001 - tried again later
        ok = False
    if ok:
        _rebuild["backoff"] = 1.0
    else:
        _rebuild["next_try"] = time.monotonic() + _rebuild["backoff"]
        _rebuild["backoff"] = min(REBUILD_BACKOFF_MAX_S, _rebuild["backoff"] * 2)
        with _pool_lock:
            if _pool is not None and (_broken(_pool) or not ok):
                bad, _pool = _pool, None
                try:
                    bad.shutdown(wait=False, cancel_futures=True)
                except Exception:  # noqa: BLE001
                    pass


def _schedule_rebuild() -> None:
    t = _rebuild["thread"]
    if (t is not None and t.is_alive()) or time.monotonic() < _rebuild["next_try"]:
        return
    t = threading.Thread(target=_rebuild_now, name="sv-pool-rebuild", daemon=True)
    _rebuild["thread"] = t
    t.start()


def ready() -> bool:
    """True only when the processes are running, not broken, and warm. A
    cold start takes longer than the route's deadline, so until then large
    calls are read in the app's process (routes/egress.py). Starts them, or
    replaces a broken pool in the background, when needed."""
    if frozen():
        return False
    with _pool_lock:
        p = _pool
    if p is None or _broken(p):
        _schedule_rebuild()
        return False
    return all(f.done() and not f.cancelled() and f.exception() is None for f in list(_warming))


def wait_warm(timeout: float) -> bool:
    """True when every process started by `warm` is ready (tests, start-up)."""
    done, pending = concurrent.futures.wait(list(_warming), timeout=timeout)
    return not pending and all(f.exception() is None and f.result() is True for f in done)


def shutdown(timeout: Optional[float] = None) -> None:
    """Stop the processes (app exit, tests); the next large call starts them
    again. With ``timeout``, waits at most that long: processes still busy
    then are terminated, and killed if they do not end."""
    global _pool
    end = None if timeout is None else time.monotonic() + timeout
    t = _rebuild["thread"]
    if t is not None and t.is_alive():
        t.join(65.0 if end is None else max(0.0, (end - time.monotonic()) / 2))
    with _pool_lock:
        p, _pool = _pool, None
        _busy["n"] = 0
        _holders.clear()
    _rebuild.update(thread=None, next_try=0.0, backoff=1.0)
    _warming.clear()
    if p is None:
        return
    if end is None:
        p.shutdown(wait=True, cancel_futures=True)
        return
    procs = list((getattr(p, "_processes", None) or {}).values())
    p.shutdown(wait=False, cancel_futures=True)
    for proc in procs:
        proc.join(max(0.0, end - time.monotonic() - 0.1))
    for proc in procs:
        if proc.is_alive():
            proc.terminate()
    for proc in procs:
        proc.join(0.05)
        if proc.is_alive():
            proc.kill()
            proc.join(0.05)


def take(session: Optional[str] = None) -> bool:
    """A slot for one large call (two parts), or False when the pool is
    busy or ``session`` already has a large call in it: the caller then
    waits (routes/egress.py). One slot per session, so a session flooding
    large calls (its late ones still running) cannot take every slot."""
    key = session or ""
    with _pool_lock:
        if _busy["n"] + 2 > POOL_SIZE or _holders.get(key, 0) >= 1:
            return False
        _busy["n"] += 2
        _holders[key] = _holders.get(key, 0) + 1
        return True


def busy() -> bool:
    with _pool_lock:
        return _busy["n"] > 0


def give(session: Optional[str] = None) -> None:
    key = session or ""
    with _pool_lock:
        _busy["n"] = max(0, _busy["n"] - 2)
        left = _holders.get(key, 0) - 1
        if left > 0:
            _holders[key] = left
        else:
            _holders.pop(key, None)


_WARMED = {"done": False}


def _noop() -> bool:
    """Runs once per process after `_warm_worker`: True when that process
    finished its warm-up read (`wait_warm` checks it)."""
    return _WARMED["done"]


def _watch_parent(parent: int, every_s: float = 0.5) -> None:
    """End this worker when the app's process is gone (killed, crashed):
    otherwise it would keep running under launchd or init."""
    import os

    while True:
        time.sleep(every_s)
        if os.getppid() != parent:
            os._exit(0)


def _warm_worker() -> None:
    """Each process, when it starts: a watch that ends it with the app's
    process, the imports, then one representative large call read end to
    end, so the rule tables and caches built on first use are ready before
    the first real call. Never raises."""
    import os
    import signal

    try:
        # Ctrl+C reaches the whole process group: the app stops its workers
        # itself, so a worker ignores it (no KeyboardInterrupt traceback).
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (ValueError, OSError, AttributeError):
        pass  # no SIGINT here: the app still stops its workers itself
    threading.Thread(target=_watch_parent, args=(os.getppid(),), name="sv-parent-watch", daemon=True).start()
    try:
        from securevector.core.egress import EgressPolicy
        from securevector.core.egress.engine import EgressContext

        sample = {"command": "git add " + " ".join(f"src/warm/mod_{i}.py" for i in range(400))
                  + " && python3 -c 'print(1)' && curl -s https://example.com/x"}
        for k in range(2):
            decide_part("Bash", sample, "/tmp/warm", "/tmp", "claude-code", [], None, True)
            outbound_part("Bash", sample, sample, EgressPolicy(), EgressContext(runtime_kind="claude-code"), None,
                          f"warm-{k}", "/tmp/warm", "/tmp", "claude-code", ())
        _WARMED["done"] = True
    except Exception:  # noqa: BLE001 - the first real call warms it instead
        pass


def decide_part(tool_name: str, tool_input: Any, cwd: Optional[str], home: Optional[str],
                runtime_kind: Optional[str], recent: Collection[str], app_port: Optional[int],
                remember: bool):
    """(decision, downloaded paths) for the call."""
    from securevector.app.services import action_rules

    decision = action_rules.decide(tool_name, tool_input, cwd=cwd, home=home, runtime_kind=runtime_kind,
                                   recent_downloads=list(recent), app_port=app_port)
    downloads = []
    if decision is None and remember:
        downloads = action_rules.downloaded_paths(tool_name, tool_input, cwd=cwd, home=home,
                                                  recent_downloads=list(recent))
    return decision, downloads


def outbound_part(tool_name: str, analysed_input: Any, tool_input: Any, policy, ctx,
                  mcp_endpoint: Optional[str], session_id: Optional[str], cwd: Optional[str],
                  home: Optional[str], runtime_kind: Optional[str], remembered: Collection[str]):
    """(outbound evaluation, prepared sequence-rule note) for the call."""
    from securevector.app.services import call_rules
    from securevector.core.egress import load_baseline_pack
    from securevector.core.egress.engine import evaluate_tool_call

    if _PACK.get("pack") is None:
        _PACK["pack"] = load_baseline_pack()
    evaluation = evaluate_tool_call(tool_name, analysed_input, policy, ctx, mcp_endpoint=mcp_endpoint,
                                    pack=_PACK["pack"])
    prepared = call_rules.prepare_note(tool_name, tool_input, session_id, cwd, home, runtime_kind,
                                       remembered=set(remembered))
    return evaluation, prepared
