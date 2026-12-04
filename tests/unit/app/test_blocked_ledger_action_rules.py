"""B8: a call stopped or held by an action rule shows on the Blocked Actions
ledger with the rule title and reason, not only the stored rule id."""

from __future__ import annotations

import pytest

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import run_migrations
from securevector.app.database.repositories.custom_tools import CustomToolsRepository


async def _repo(tmp_path) -> CustomToolsRepository:
    db = DatabaseConnection(tmp_path / "ledger.db")
    await run_migrations(db)
    return CustomToolsRepository(db)


@pytest.mark.asyncio
async def test_action_rule_rows_carry_title_and_reason(tmp_path):
    repo = await _repo(tmp_path)
    # The row shape egress.py's _audit_action writes for a hold and a stop.
    await repo.log_tool_call_audit(
        "Read", "Read", "block",
        reason="sv.action.private_key_read (hold): reads a private key file",
        runtime_kind="codex", session_id="s1")
    await repo.log_tool_call_audit(
        "Bash", "Bash", "block",
        reason="sv.action.destructive_delete (stop): deletes a system folder",
        runtime_kind="cursor", session_id="s2")
    await repo.log_tool_call_audit("Bash", "Bash", "block", reason="deny shell", session_id="s3")
    led = await repo.get_blocked_ledger(window_days=7)
    rows = {r["reason"]: r for r in led["by_reason"]}

    held = rows["sv.action.private_key_read (hold): reads a private key file"]
    assert held["rule_id"] == "sv.action.private_key_read"
    assert held["rule_title"] == "Private key read"
    assert held["rule_reason"] == "reads a private key file"
    assert held["rule_effect"] == "hold"

    stopped = rows["sv.action.destructive_delete (stop): deletes a system folder"]
    assert stopped["rule_title"] == "System folder delete"
    assert stopped["rule_effect"] == "stop"

    # Other blocks are unchanged.
    assert "rule_title" not in rows["deny shell"]


@pytest.mark.asyncio
async def test_unknown_action_rule_id_keeps_the_raw_reason(tmp_path):
    repo = await _repo(tmp_path)
    await repo.log_tool_call_audit(
        "Bash", "Bash", "block", reason="sv.action.not_a_rule (stop): x", session_id="s1")
    led = await repo.get_blocked_ledger(window_days=7)
    assert "rule_title" not in led["by_reason"][0]
