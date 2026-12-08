"""Shared teardown for the app tests."""

import asyncio
import logging
import threading

import pytest

from securevector.app.database.connection import DatabaseConnection
from tests import machine_speed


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
        # Close on a helper thread and give up after five seconds. A
        # connection opened on another event loop can leave ``disconnect``
        # waiting for an answer that is delivered to that other loop, and a
        # timeout inside the same loop does not always get control back, so
        # the wait is bounded from outside instead.
        failed = []

        def _disconnect(db=db, failed=failed):
            try:
                asyncio.run(db.disconnect())
            except Exception:  # noqa: BLE001 - reported to the fallback below
                failed.append(True)

        closer = threading.Thread(target=_disconnect, name="test-db-close", daemon=True)
        closer.start()
        closer.join(5.0)
        if not closer.is_alive() and not failed and getattr(db, "_connection", None) is None:
            continue
        # Not closed in time: stop its worker thread at least.
        conn, db._connection = getattr(db, "_connection", None), None
        # aiosqlite 0.22 renamed _stop_running() to stop().
        stop = getattr(conn, "stop", None) or getattr(conn, "_stop_running", None)
        try:
            if stop is not None:
                stop()
        except Exception:  # noqa: BLE001 - best effort at teardown
            logging.getLogger(__name__).debug("database thread not stopped", exc_info=True)


@pytest.fixture
def route_time_for_this_machine(monkeypatch):
    """The evaluate route answers within fixed time limits and holds a call
    that passes them. Tests that expect everyday calls to be allowed were
    measured on a development laptop; on a slower machine the same limits
    are stretched by how much slower it is, so the test still checks the
    route and not the runner. Unchanged on a machine as fast as that one."""
    factor = machine_speed.factor()
    if factor > 1.0:
        from securevector.app.server.routes import egress

        for name in ("_ROUTE_DEADLINE_S", "_COMMIT_CAP_S", "_DECIDE_DEADLINE_S"):
            monkeypatch.setattr(egress, name, getattr(egress, name) * factor)
    yield factor
