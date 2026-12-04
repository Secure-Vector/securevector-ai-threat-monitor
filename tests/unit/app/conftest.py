"""Shared teardown for the app tests."""

import asyncio

import pytest

from securevector.app.database.connection import DatabaseConnection


@pytest.fixture(autouse=True)
def _close_databases_opened_by_the_test(monkeypatch):
    """Close every database connection a test opened and left open. Each
    open aiosqlite connection is a thread: helpers that return a manager or
    store without closing its database left about a thousand threads
    running by the middle of a full run."""
    opened = []
    real_init = DatabaseConnection.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        opened.append(self)

    monkeypatch.setattr(DatabaseConnection, "__init__", init)
    yield
    for db in opened:
        if getattr(db, "_connection", None) is None:
            continue
        try:
            asyncio.run(asyncio.wait_for(db.disconnect(), 5.0))
        except Exception:  # noqa: BLE001 - best effort: stop its thread at least
            conn, db._connection = db._connection, None
            try:
                conn._stop_running()
            except Exception:  # noqa: BLE001
                pass
