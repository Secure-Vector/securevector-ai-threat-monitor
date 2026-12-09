"""A spare commit connection whose worker thread has ended is never handed out.

The evaluate route keeps a few spare database connections for its commits.
The connection library runs each on a worker thread; that thread ends when
it has to hand an answer to an event loop that was closed. A call on such a
connection is never answered, and the spare list hands out the newest one
first, so one dead connection held every call that drew it ("could not read
this command in time") until the list was replaced.
"""

import asyncio
from types import SimpleNamespace

import aiosqlite
import pytest

from securevector.app.server.routes import egress


async def _dead_connection(path):
    conn = await aiosqlite.connect(str(path), isolation_level=None)
    queue = getattr(conn, "_tx", None)
    if queue is None or not hasattr(queue, "put_nowait"):
        await conn.close()
        pytest.skip("this version of the connection library has no worker queue to end")
    closed = asyncio.new_event_loop()
    future = closed.create_future()
    closed.close()
    queue.put_nowait((future, lambda: 1))
    thread = getattr(conn, "_thread", conn)
    thread.join(3.0)
    if thread.is_alive():
        await conn.close()
        pytest.skip("this version of the connection library survives a closed loop")
    return conn


@pytest.fixture
def pool(tmp_path):
    path = tmp_path / "pool.db"
    with egress._COMMIT_POOL_LOCK:
        saved = dict(egress._COMMIT_POOL)
        egress._COMMIT_POOL.clear()
    yield path
    with egress._COMMIT_POOL_LOCK:
        egress._COMMIT_POOL.clear()
        egress._COMMIT_POOL.update(saved)


@pytest.mark.asyncio
async def test_a_dead_spare_connection_is_not_handed_out(pool):
    dead = await _dead_connection(pool)
    egress._COMMIT_POOL[str(pool)] = [dead]

    txdb = await asyncio.wait_for(egress._open_commit(SimpleNamespace(db_path=pool)), 3.0)
    assert txdb.conn is not dead
    cursor = await asyncio.wait_for(txdb.conn.execute("SELECT 1"), 3.0)
    assert (await cursor.fetchone())[0] == 1
    await cursor.close()
    await txdb.conn.close()


@pytest.mark.asyncio
async def test_closing_a_dead_connection_returns(pool):
    dead = await _dead_connection(pool)
    await asyncio.wait_for(egress._close_quietly(dead), 3.0)


@pytest.mark.asyncio
async def test_a_dead_connection_is_not_kept_as_a_spare(pool):
    dead = await _dead_connection(pool)
    txdb = egress._CommitDb(SimpleNamespace(db_path=pool), dead)
    await asyncio.wait_for(egress._pool_or_close(txdb), 3.0)
    assert dead not in egress._COMMIT_POOL.get(str(pool), [])
