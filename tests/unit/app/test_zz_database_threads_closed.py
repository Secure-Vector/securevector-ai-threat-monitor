"""A database a test opens and never closes is closed after the test
(tests/unit/app/conftest.py). Each open aiosqlite connection is a thread;
helpers that returned a manager or store without closing its database left
about a thousand of them running by the middle of a full run.

The two tests run in file order: the first leaves a connection open, the
second checks its thread is gone.
"""

import asyncio
import threading

from securevector.app.database.connection import DatabaseConnection

_LEFT: dict = {}


def _db_threads() -> int:
    # Older versions of the library subclass Thread; newer ones start a plain
    # thread whose target function lives in the library.
    def _is_db_thread(t) -> bool:
        if type(t).__module__ == "aiosqlite.core":
            return True
        return getattr(getattr(t, "_target", None), "__module__", "") == "aiosqlite.core"

    return sum(1 for t in threading.enumerate() if _is_db_thread(t))


def test_a_helper_leaves_its_database_open(tmp_path):
    db = DatabaseConnection(tmp_path / "left-open.db")
    asyncio.run(db.fetch_one("SELECT 1"))
    _LEFT["db"] = db
    _LEFT["threads"] = _db_threads()
    assert _LEFT["threads"] >= 1


def test_its_connection_thread_is_gone_after_the_test():
    db = _LEFT["db"]
    assert db._connection is None
    assert _db_threads() <= _LEFT["threads"] - 1
