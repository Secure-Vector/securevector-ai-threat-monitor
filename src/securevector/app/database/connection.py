"""
Async SQLite database connection management.

Provides:
- Async connection pool using aiosqlite
- Context manager for safe connection handling
- Database initialization and health checks
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator, Awaitable, Callable, Optional, TypeVar

import aiosqlite

from securevector.app.utils.loop_safe import LoopSafeLock
from securevector.app.utils.platform import get_database_path

logger = logging.getLogger(__name__)

T = TypeVar("T")

# How often a waiting call looks at whether the worker thread is still there.
_WORKER_CHECK_S = 0.25


def _restrict_to_owner(db_path: Path) -> None:
    """0600 on the database and its WAL siblings, best effort.

    POSIX only: on Windows `chmod` cannot express "this user only", and access
    there relies on the parent directory's ACL, so attempting it would report
    success without restricting anything.

    Never raises. A database on a filesystem that cannot represent the mode
    (a network share, a FAT volume) still has to open, and failing the whole
    app over a permission bit would be the worse outcome; the warning is what
    a security review reads.
    """
    if os.name != "posix":
        return
    for path in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        try:
            if path.exists():
                os.chmod(path, 0o600)
        except OSError as exc:  # noqa: PERF203 - one warning per sibling is the point
            logger.warning("Could not restrict %s to its owner: %s", path, exc)


def _worker_alive(connection) -> bool:
    """Whether the connection's worker thread is still running.

    The library keeps the thread on ``_thread`` in newer versions and is
    itself the thread in older ones. Anything that cannot be read counts
    as alive, so an unknown layout never forces a reconnect."""
    thread = getattr(connection, "_thread", connection)
    is_alive = getattr(thread, "is_alive", None)
    if not callable(is_alive):
        return True
    try:
        return bool(is_alive())
    except Exception:  # noqa: BLE001 - unknown layout: treat as alive
        return True


class DatabaseConnection:
    """
    Async SQLite database connection manager.

    Provides connection pooling and context management for
    safe async database operations.
    """

    def __init__(self, db_path: Optional[Path] = None):
        """
        Initialize database connection manager.

        Args:
            db_path: Path to SQLite database file. Uses default if not provided.
        """
        self.db_path = db_path or get_database_path()
        self._connection: Optional[aiosqlite.Connection] = None
        # Lock is lazy-initialised on first async access. On Python 3.9
        # `asyncio.Lock()` calls `events.get_event_loop()` eagerly, which
        # raises `RuntimeError: There is no current event loop` whenever
        # the connection is constructed from sync code that hasn't yet
        # entered an event loop (e.g., pytest fixtures that build the
        # connection before `asyncio.run`). On 3.10+ the loop binding is
        # deferred internally so direct construction is fine. Lazy-init
        # keeps both paths working. Asyncio's cooperative single-thread
        # model makes the check + assign race-free without a sync
        # primitive.
        self._lock: Optional[LoopSafeLock] = None
        # Serialises transaction() callers. Every caller shares the one
        # connection, so two overlapping BEGIN ... COMMIT bodies would nest
        # (and one side's ROLLBACK would discard the other's work).
        # Lazy-initialised for the same reason as _lock.
        self._tx_lock: Optional[LoopSafeLock] = None

    async def connect(self) -> aiosqlite.Connection:
        """
        Get or create database connection.

        Returns:
            Active aiosqlite connection.
        """
        if self._lock is None:
            self._lock = LoopSafeLock()
        async with self._lock:
            if self._connection is not None and not _worker_alive(self._connection):
                # The connection's worker thread has ended (for example an
                # answer could not be handed back to an event loop that was
                # already closed). Calls on it would wait for ever, so it is
                # dropped and a new connection is opened below.
                logger.warning("Database worker thread has ended; reconnecting")
                self._connection = None
            if self._connection is None:
                logger.info(f"Connecting to database: {self.db_path}")
                self._connection = await aiosqlite.connect(
                    self.db_path,
                    isolation_level=None,  # Autocommit mode
                )
                # Enable foreign keys
                await self._pragma("PRAGMA foreign_keys = ON")
                # Enable WAL mode for better concurrency
                await self._pragma("PRAGMA journal_mode = WAL")
                # Wait up to 5s for a competing writer instead of failing
                # instantly. WAL allows concurrent readers but still only one
                # writer, and this app writes from several places at once
                # (hook ingest, the UI, background pruning). Without a busy
                # timeout SQLite raises "database is locked" the moment two
                # writes overlap, which surfaces as a dropped audit row — the
                # one thing an enforcement log must never do.
                await self._pragma("PRAGMA busy_timeout = 5000")
                # The audit trail is a security record, so it is readable only
                # by the OS user that installed the app (a 6.0.0 release-gate
                # criterion, alongside the terminals token file). Done after
                # the journal_mode pragma on purpose: that is what creates the
                # -wal and -shm siblings, and they hold the same rows as the
                # database itself, so restricting only the .db would leave
                # recent writes world readable.
                _restrict_to_owner(self.db_path)
                # Row factory for dict-like access
                self._connection.row_factory = aiosqlite.Row
                logger.info("Database connection established")

            return self._connection

    async def _pragma(self, sql: str) -> None:
        """Run a connect-time PRAGMA and close its cursor. Some return a row
        (journal_mode, busy_timeout); left unread, that statement stays open."""
        cursor = await self._connection.execute(sql)
        await cursor.close()

    async def disconnect(self) -> None:
        """Close database connection if open."""
        if self._lock is None:
            # No connect() ever ran → nothing to disconnect. Lazy-init
            # mirrors the connect() pattern so disconnect-before-connect
            # is a no-op rather than NoneType errors.
            return
        async with self._lock:
            if self._connection is not None:
                logger.info("Closing database connection")
                if _worker_alive(self._connection):
                    await self._connection.close()
                # A connection whose worker has ended cannot answer a close.
                self._connection = None

    async def is_connected(self) -> bool:
        """Check if database connection is active."""
        return self._connection is not None

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[aiosqlite.Connection, None]:
        """
        Context manager for database transactions.

        Automatically commits on success, rolls back on error.

        Yields:
            Active database connection within transaction.
        """
        conn = await self.connect()
        if self._tx_lock is None:
            self._tx_lock = LoopSafeLock()
        async with self._tx_lock:
            # IMMEDIATE takes the write lock up front, so busy_timeout covers
            # a competing writer (another process finishing its shutdown, for
            # one). A deferred BEGIN that reads first and writes later gets
            # "database is locked" at the upgrade without waiting at all.
            # A failed BEGIN opened nothing, so there is nothing to roll back.
            await conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                # Another coroutine on this shared connection may already
                # have committed (repositories call conn.commit() directly);
                # the statements are durable then, and a bare COMMIT would
                # fail with "no transaction is active".
                if conn.in_transaction:
                    await conn.execute("COMMIT")
            except BaseException:
                # Roll back only what is still open: SQLite rolls a
                # transaction back by itself on some errors (SQLITE_BUSY,
                # SQLITE_FULL), and a ROLLBACK then raises "cannot rollback -
                # no transaction is active", which used to replace the real
                # error. The original exception always propagates.
                if conn.in_transaction:
                    try:
                        await conn.execute("ROLLBACK")
                    except Exception as rollback_exc:  # noqa: BLE001
                        logger.warning("Rollback after a failed transaction failed: %s", rollback_exc)
                raise

    async def _call(self, op: Callable[[aiosqlite.Connection], Awaitable[T]]) -> T:
        """Run one operation on the connection and return its answer.

        The worker thread can end while this call is already queued behind
        the job that ended it; the call would then never be answered. So the
        wait looks at the worker now and then. A call the worker never
        reached did not run, so it is run once more on a new connection."""
        for attempt in (0, 1):
            conn = await self.connect()
            task = asyncio.ensure_future(op(conn))
            try:
                while True:
                    done, _ = await asyncio.wait({task}, timeout=_WORKER_CHECK_S)
                    if done:
                        return task.result()
                    if not _worker_alive(conn):
                        break
            except BaseException:
                task.cancel()
                raise
            task.cancel()
            if attempt == 0:
                logger.warning("Database worker thread ended during a call; running it again")
        raise RuntimeError("Database worker thread ended during a call")

    async def execute(
        self, sql: str, parameters: tuple = ()
    ) -> aiosqlite.Cursor:
        """
        Execute a SQL statement.

        Args:
            sql: SQL statement to execute.
            parameters: Parameters for the statement.

        Returns:
            Cursor with results.
        """
        return await self._call(lambda conn: conn.execute(sql, parameters))

    async def execute_many(
        self, sql: str, parameters: list[tuple]
    ) -> aiosqlite.Cursor:
        """
        Execute a SQL statement with multiple parameter sets.

        Args:
            sql: SQL statement to execute.
            parameters: List of parameter tuples.

        Returns:
            Cursor with results.
        """
        return await self._call(lambda conn: conn.executemany(sql, parameters))

    async def fetch_one(
        self, sql: str, parameters: tuple = ()
    ) -> Optional[aiosqlite.Row]:
        """
        Execute SQL and fetch one result.

        Args:
            sql: SQL query to execute.
            parameters: Parameters for the query.

        Returns:
            Single row or None if no results.
        """
        async def read(conn):
            cursor = await conn.execute(sql, parameters)
            try:
                return await cursor.fetchone()
            finally:
                # Closed here, not left to garbage collection: an open read
                # statement makes a later DROP or ALTER on this connection
                # fail with "database table is locked".
                await cursor.close()

        return await self._call(read)

    async def fetch_all(
        self, sql: str, parameters: tuple = ()
    ) -> list[aiosqlite.Row]:
        """
        Execute SQL and fetch all results.

        Args:
            sql: SQL query to execute.
            parameters: Parameters for the query.

        Returns:
            List of rows.
        """
        async def read(conn):
            cursor = await conn.execute(sql, parameters)
            try:
                return await cursor.fetchall()
            finally:
                await cursor.close()

        return await self._call(read)

    async def health_check(self) -> dict:
        """
        Check database health and return status.

        Returns:
            Dictionary with health status information.
        """
        try:
            conn = await self.connect()
            # Simple query to verify connection
            cursor = await conn.execute("SELECT 1")
            await cursor.fetchone()

            # Get record count
            cursor = await conn.execute(
                "SELECT COUNT(*) FROM threat_intel_records"
            )
            row = await cursor.fetchone()
            record_count = row[0] if row else 0

            return {
                "connected": True,
                "record_count": record_count,
                "path": str(self.db_path),
            }
        except Exception:
            logger.error("Database health check failed", exc_info=True)
            return {
                "connected": False,
                "error": "Database health check failed",
            }


# Global database instance
_db: Optional[DatabaseConnection] = None


def get_database() -> DatabaseConnection:
    """
    Get the global database connection instance.

    Returns:
        DatabaseConnection instance.

    Raises:
        RuntimeError: If database not initialized.
    """
    global _db
    if _db is None:
        _db = DatabaseConnection()
    return _db


async def init_database(db_path: Optional[Path] = None) -> DatabaseConnection:
    """
    Initialize the global database connection.

    Args:
        db_path: Optional custom database path.

    Returns:
        Initialized DatabaseConnection instance.
    """
    global _db
    _db = DatabaseConnection(db_path)
    await _db.connect()
    return _db


async def close_database() -> None:
    """Close the global database connection."""
    global _db
    if _db is not None:
        await _db.disconnect()
        _db = None
