"""A database connection whose worker thread has died must not hang.

The connection library runs each call on a worker thread and hands the
answer back to the event loop that asked. If that loop has been closed in
the meantime, handing the answer back fails inside the worker and the
worker thread ends. Calls made after that would wait for ever, so the app's
connection wrapper notices a dead worker and opens a new connection.
"""

import asyncio

import pytest

from securevector.app.database.connection import DatabaseConnection


def _kill_worker(conn):
    """End the connection's worker the way a closed event loop does."""
    queue = getattr(conn, "_tx", None)
    if queue is None or not hasattr(queue, "put_nowait"):
        pytest.skip("this version of the connection library has no worker queue to end")
    dead = asyncio.new_event_loop()
    future = dead.create_future()
    dead.close()
    try:
        queue.put_nowait((future, lambda: 1))
    except Exception:  # noqa: BLE001 - a different queue item shape
        pytest.skip("this version of the connection library uses another queue item")
    thread = getattr(conn, "_thread", conn)
    thread.join(3.0)
    if thread.is_alive():
        pytest.skip("this version of the connection library survives a closed loop")


@pytest.mark.asyncio
async def test_a_call_after_the_worker_died_is_answered(tmp_path):
    db = DatabaseConnection(tmp_path / "t.db")
    await db.execute("CREATE TABLE t (n INTEGER)")
    await db.execute("INSERT INTO t (n) VALUES (7)")
    _kill_worker(db._connection)

    rows = await asyncio.wait_for(db.fetch_all("SELECT n FROM t"), 3.0)
    assert [r["n"] for r in rows] == [7]

    await asyncio.wait_for(db.disconnect(), 3.0)


@pytest.mark.asyncio
async def test_disconnect_after_the_worker_died_returns(tmp_path):
    db = DatabaseConnection(tmp_path / "t.db")
    await db.execute("CREATE TABLE t (n INTEGER)")
    _kill_worker(db._connection)

    await asyncio.wait_for(db.disconnect(), 3.0)
    assert db._connection is None
