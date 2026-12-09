"""
An async lock that several event loops can share.

The evaluate route runs each tool-call evaluation on a worker thread with
its own event loop (routes/egress.py), while the app's other routes run on
the main loop. Both reach the same database connection and repositories.
``asyncio.Lock`` binds itself to the first loop that waits on it and raises
when a coroutine on another loop waits later, so shared locks use this one.

Waiters on one loop queue on that loop's own ``asyncio.Lock`` (no polling,
first come first served); only the first of them polls the shared
``threading.Lock``, with short sleeps. Thousands of waiters therefore cost
nothing while they wait (a polling waiter each would starve the
interpreter).
"""

from __future__ import annotations

import asyncio
import threading


class LoopSafeLock:
    """``async with`` lock usable from any event loop on any thread. Not
    reentrant, like ``asyncio.Lock``. A waiter that is cancelled holds
    nothing."""

    __slots__ = ("_lock", "_guard", "_per_loop", "_held_by")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._guard = threading.Lock()
        self._per_loop: dict = {}
        self._held_by = None

    def _loop_lock(self, loop) -> asyncio.Lock:
        with self._guard:
            lock = self._per_loop.get(loop)
            if lock is None:
                if len(self._per_loop) > 64:
                    # Loops that are gone: keep the ones in use.
                    self._per_loop = {lp: lk for lp, lk in self._per_loop.items()
                                      if lk.locked() and not lp.is_closed()}
                lock = self._per_loop[loop] = asyncio.Lock()
            return lock

    async def acquire(self) -> bool:
        local = self._loop_lock(asyncio.get_running_loop())
        await local.acquire()
        try:
            delay = 0.0005
            while not self._lock.acquire(blocking=False):
                await asyncio.sleep(delay)
                delay = min(delay * 2, 0.01)
        except BaseException:
            local.release()
            raise
        self._held_by = local
        return True

    def release(self) -> None:
        local, self._held_by = self._held_by, None
        self._lock.release()
        if local is not None:
            local.release()

    def release_from_thread(self, loop) -> None:
        """Release from a thread other than the one running ``loop`` (the
        loop that acquired). Waiters on every other loop can take the lock
        at once; the acquiring loop's own queue is released on that loop.
        If that loop never runs again, only its own queue stays closed, and
        nothing else waits there."""
        local, self._held_by = self._held_by, None
        self._lock.release()
        if local is None:
            return
        try:
            loop.call_soon_threadsafe(local.release)
        except RuntimeError:       # that loop is closed
            local.release()

    def locked(self) -> bool:
        return self._lock.locked()

    async def __aenter__(self) -> None:
        await self.acquire()

    async def __aexit__(self, *exc) -> None:
        self.release()


class LazySemaphore:
    """An ``asyncio.Semaphore`` made at first use, inside the running loop.

    On Python 3.9 a semaphore binds to an event loop when it is created, so
    one created when its module is imported has the wrong loop or none. For
    use from one event loop, like the semaphore it wraps."""

    __slots__ = ("_initial", "_sem")

    def __init__(self, value: int = 1) -> None:
        self._initial = value
        self._sem = None

    def _get(self) -> asyncio.Semaphore:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self._initial)
        return self._sem

    @property
    def _value(self) -> int:
        return self._initial if self._sem is None else self._sem._value

    def locked(self) -> bool:
        return self._sem is not None and self._sem.locked()

    async def __aenter__(self) -> None:
        await self._get().acquire()

    async def __aexit__(self, *exc) -> None:
        self._get().release()
