"""Upgrade from 6.2.0: tables changed in 6.3.0 keep their rows.

Each test builds a database, puts one table back into its exact 6.2.0 shape
(taken from ``git show origin/master:src/securevector/app/database/migrations.py``
at 6.2.0), writes a few rows the way 6.2.0 wrote them, runs the startup path
(``init_database_schema``: migrations plus the ensure steps), and checks that:

* the rows are kept and read back through the repository layer;
* the new 6.3.0 columns exist and are empty on old rows;
* running the startup path a second time changes neither schema nor rows.

The 6.3.0 changes covered:

* ``jit_access_requests.origin`` and ``response_holds.origin`` (plus
  ``response_holds.outcome``, which is also new in 6.3.0);
* ``session_rule_state``: ``cred_level``, ``call_count``, ``cred_call``,
  ``outside_call``, ``last_call_at``;
* ``mod_inventory``: ``exec_hash`` (config trust v2 content hash) and
  ``unchecked``.
"""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timezone

import pytest

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.database.repositories.call_rules import CallRulesRepository
from securevector.app.database.repositories.config_trust import ConfigTrustRepository
from securevector.app.database.repositories.jit_access import JitAccessRepository
from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")

# 6.2.0 DDL, verbatim from the 6.2.0 migrations module.
SESSION_RULE_STATE_620 = (
    "CREATE TABLE session_rule_state ("
    "session_id TEXT PRIMARY KEY, cred_read_at TEXT, outside_read_at TEXT, "
    "cleared_cred_at TEXT, cleared_outside_at TEXT, last_held_at TEXT, "
    "fired_rules TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')"
)
RESPONSE_HOLDS_620 = (
    "CREATE TABLE response_holds ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '', "
    "harness TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'shadow', rule TEXT NOT NULL DEFAULT '')"
)
MOD_INVENTORY_620 = """
    CREATE TABLE mod_inventory (
        mod_key          TEXT PRIMARY KEY,
        version          TEXT,
        managed          INTEGER NOT NULL DEFAULT 0,
        enabled_json     TEXT,
        handlers_json    TEXT,
        permissions_json TEXT,
        manifest_hash    TEXT,
        tree_hash        TEXT,
        first_seen       TEXT NOT NULL,
        last_seen        TEXT NOT NULL
    )
"""


async def _startup(path) -> None:
    db = DatabaseConnection(path)
    try:
        await init_database_schema(db)
    finally:
        await db.disconnect()


async def _read(path, fn):
    db = DatabaseConnection(path)
    try:
        return await fn(db)
    finally:
        await db.disconnect()


def _snapshot(path, table):
    with sqlite3.connect(path) as raw:
        cols = [tuple(r) for r in raw.execute(f"PRAGMA table_info({table})")]
        rows = sorted(tuple(r) for r in raw.execute(f"SELECT * FROM {table}"))
    return cols, rows


def _columns(path, table):
    with sqlite3.connect(path) as raw:
        return {r[1] for r in raw.execute(f"PRAGMA table_info({table})")}


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "upgrade.db"
    asyncio.run(_startup(path))
    return path


def _as_620(path, *statements):
    with sqlite3.connect(path) as raw:
        for s in statements:
            raw.execute(s)
        raw.commit()


def _upgrade_twice(path, table):
    asyncio.run(_startup(path))
    first = _snapshot(path, table)
    asyncio.run(_startup(path))
    assert _snapshot(path, table) == first, f"second startup changed {table}"


# --- origin on approval requests and hold events ---------------------------------------


def test_jit_access_requests_keep_rows_and_gain_origin(db_path):
    _as_620(db_path, "ALTER TABLE jit_access_requests DROP COLUMN origin")
    assert "origin" not in _columns(db_path, "jit_access_requests")
    with sqlite3.connect(db_path) as raw:
        for rid, status in (("req-1", "pending"), ("req-2", "approved"), ("req-3", "denied")):
            raw.execute(
                "INSERT INTO jit_access_requests (id, tool_id, function_name, runtime_kind, session_id, "
                "justification, rule_source, requested_at, status, held_by) "
                "VALUES (?, 'Bash', 'Bash', 'claude-code', 's-620', 'deploy', 'local', ?, ?, 'cred')",
                (rid, NOW, status),
            )
        raw.commit()

    _upgrade_twice(db_path, "jit_access_requests")

    assert "origin" in _columns(db_path, "jit_access_requests")

    async def read(db):
        repo = JitAccessRepository(db)
        return [await repo.get_request(r) for r in ("req-1", "req-2", "req-3")]

    rows = asyncio.run(_read(db_path, read))
    assert [r["status"] for r in rows] == ["pending", "approved", "denied"]
    assert all(r["session_id"] == "s-620" and r["held_by"] == "cred" for r in rows)
    assert all(r["origin"] is None for r in rows)


def test_response_holds_keep_rows_and_gain_origin_and_outcome(db_path):
    _as_620(db_path, "DROP TABLE response_holds", RESPONSE_HOLDS_620,
            "CREATE INDEX IF NOT EXISTS idx_response_holds_mode_ts ON response_holds (mode, ts)")
    with sqlite3.connect(db_path) as raw:
        for sid, mode in (("s-1", "shadow"), ("s-2", "shadow"), ("s-3", "active")):
            raw.execute("INSERT INTO response_holds (ts, session_id, harness, mode, rule) "
                        "VALUES (?, ?, 'claude-code', ?, 'cred_then_send')", (NOW, sid, mode))
        raw.commit()

    _upgrade_twice(db_path, "response_holds")

    assert {"origin", "outcome"} <= _columns(db_path, "response_holds")

    async def read(db):
        repo = ResponseRungsRepository(db)
        return (await repo.holds_since("2000-01-01T00:00:00"),
                await repo.test_event_counts("claude-code", "2000-01-01T00:00:00"))

    by_mode, counts = asyncio.run(_read(db_path, read))
    assert by_mode == {"shadow": 2, "active": 1}
    # An old row has no origin: counted as app-launched, as 6.2.0 did.
    assert counts == {"app": 2, "terminal": 0}


# --- session_rule_state ----------------------------------------------------------------


def test_session_rule_state_keeps_rows_and_gains_columns(db_path):
    _as_620(db_path, "DROP TABLE session_rule_state", SESSION_RULE_STATE_620)
    with sqlite3.connect(db_path) as raw:
        raw.execute("INSERT INTO session_rule_state (session_id, cred_read_at, last_held_at, fired_rules, "
                    "updated_at) VALUES ('s-a', ?, ?, 'cred_then_send', ?)", (NOW, NOW, NOW))
        raw.execute("INSERT INTO session_rule_state (session_id, outside_read_at, updated_at) "
                    "VALUES ('s-b', ?, ?)", (NOW, NOW))
        raw.commit()

    _upgrade_twice(db_path, "session_rule_state")

    assert {"cred_level", "call_count", "cred_call", "outside_call", "last_call_at"} <= \
        _columns(db_path, "session_rule_state")

    async def read(db):
        repo = CallRulesRepository(db)
        return await repo.get("s-a"), await repo.get("s-b"), await repo.fired_for(["s-a", "s-b"])

    a, b, fired = asyncio.run(_read(db_path, read))
    assert a["cred_read_at"] == NOW and a["last_held_at"] == NOW and a["fired_rules"] == "cred_then_send"
    assert b["outside_read_at"] == NOW and b["cred_read_at"] is None
    assert a["call_count"] == 0 and b["call_count"] == 0
    assert a["cred_level"] is None and a["last_call_at"] is None
    assert "s-a" in fired


# --- mod_inventory (config trust v2 content hash) ----------------------------------------


def test_mod_inventory_keeps_rows_and_gains_content_hash(db_path):
    _as_620(db_path, "DROP TABLE mod_inventory", MOD_INVENTORY_620)
    with sqlite3.connect(db_path) as raw:
        for key in ("claude-code:securevector-guard", "codex:other-mod"):
            raw.execute("INSERT INTO mod_inventory (mod_key, version, managed, enabled_json, handlers_json, "
                        "permissions_json, manifest_hash, tree_hash, first_seen, last_seen) "
                        "VALUES (?, '1.0.0', 1, '[\"user\"]', '[\"PreToolUse\"]', '[]', 'm-hash', 't-hash', ?, ?)",
                        (key, NOW, NOW))
        raw.commit()

    _upgrade_twice(db_path, "mod_inventory")

    assert {"exec_hash", "unchecked"} <= _columns(db_path, "mod_inventory")

    mods = asyncio.run(_read(db_path, lambda db: ConfigTrustRepository(db).mods()))
    assert set(mods) == {"claude-code:securevector-guard", "codex:other-mod"}
    for m in mods.values():
        assert m["manifest_hash"] == "m-hash" and m["tree_hash"] == "t-hash"
        assert m["version"] == "1.0.0" and m["first_seen"] == NOW
        assert m["exec_hash"] is None and m["unchecked"] is None
