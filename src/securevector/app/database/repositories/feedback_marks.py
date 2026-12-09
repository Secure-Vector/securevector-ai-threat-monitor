""""Was this right?" marks on detections, blocks and holds.

A person marks one item right or wrong; the app keeps a per-rule count so
false positives per rule can be measured from real use. The rule id is read
from the marked row itself (the id the Threats and Blocked Actions rows
already carry), never taken from the page. Marks are local only and are
never read by any enforcement path.
"""

from __future__ import annotations

import json
from typing import Iterable, Optional

from securevector.app.database.connection import DatabaseConnection

KINDS = ("detection", "block", "hold")
VERDICTS = ("right", "wrong")
AUDIT_KINDS = ("block", "hold")
CALL_RULE_TOOL = "sv.call_rule"  # services/call_rules.TOOL_ID
UNMATCHED = "unmatched"


def detection_rule(matched_rules) -> str:
    """The first matched rule's id (``rule_id`` or legacy ``id``); the ML
    verdict carries ``sv_guardian_model``."""
    if isinstance(matched_rules, str):
        try:
            matched_rules = json.loads(matched_rules)
        except (TypeError, ValueError):
            matched_rules = []
    for mr in matched_rules or []:
        if isinstance(mr, dict):
            rid = mr.get("rule_id") or mr.get("id")
            if rid:
                return str(rid)
    return UNMATCHED


def audit_rule(row) -> tuple[str, str]:
    """(kind, rule id) for a blocked audit row: an action rule from its
    reason, a sequence rule from its function name, else the tool id the
    tool permission rule is keyed by."""
    from securevector.app.database.repositories.custom_tools import _ACTION_REASON

    m = _ACTION_REASON.match(str(row["reason"] or ""))
    if m:
        return ("hold" if m.group(2) == "hold" else "block"), m.group(1)
    if row["tool_id"] == CALL_RULE_TOOL:
        return "hold", str(row["function_name"] or "")
    return "block", str(row["tool_id"] or row["function_name"] or "")


def _ns(kind: str) -> tuple[str, ...]:
    return AUDIT_KINDS if kind in AUDIT_KINDS else (kind,)


class FeedbackMarksRepository:
    def __init__(self, db: DatabaseConnection):
        self.db = db

    async def _resolve(self, kind: str, item_id: str) -> Optional[tuple[str, str]]:
        if kind == "detection":
            row = await self.db.fetch_one(
                "SELECT matched_rules FROM threat_intel_records WHERE id = ?", (item_id,))
            return ("detection", detection_rule(row["matched_rules"])) if row else None
        try:
            audit_id = int(item_id)
        except (TypeError, ValueError):
            return None
        row = await self.db.fetch_one(
            "SELECT tool_id, function_name, reason, action FROM tool_call_audit WHERE id = ?", (audit_id,))
        if not row or row["action"] != "block":
            return None
        return audit_rule(row)

    async def set_mark(self, kind: str, item_id: str, verdict: str) -> Optional[dict]:
        """Set or replace the mark on one item. None when the item does not
        exist (or is not a block or hold)."""
        if kind not in KINDS or verdict not in VERDICTS:
            raise ValueError("unknown kind or verdict")
        item_id = str(item_id)
        resolved = await self._resolve(kind, item_id)
        if resolved is None:
            return None
        real_kind, rule_id = resolved
        await _upsert(self.db, real_kind, item_id, rule_id, verdict)
        if real_kind == "detection":
            await _sync_disposition(self.db, item_id, verdict)
        row = await self.db.fetch_one(
            "SELECT * FROM feedback_marks WHERE item_kind = ? AND item_id = ?", (real_kind, item_id))
        return dict(row)

    async def clear_mark(self, kind: str, item_id: str) -> bool:
        if kind not in KINDS:
            raise ValueError("unknown kind")
        ns = _ns(kind)
        cur = await self.db.execute(
            f"DELETE FROM feedback_marks WHERE item_id = ? AND item_kind IN ({','.join('?' * len(ns))})",
            (str(item_id), *ns),
        )
        if kind == "detection":
            await _sync_disposition(self.db, str(item_id), None)
        return bool(cur.rowcount)

    async def marks_for(self, kind: str, item_ids: Iterable[str]) -> dict:
        """{item_id: verdict} for the named items."""
        ids = [str(i) for i in item_ids][:500]
        if kind not in KINDS or not ids:
            return {}
        ns = _ns(kind)
        rows = await self.db.fetch_all(
            f"SELECT item_id, verdict FROM feedback_marks WHERE item_kind IN ({','.join('?' * len(ns))}) "
            f"AND item_id IN ({','.join('?' * len(ids))})",
            (*ns, *ids),
        )
        return {r["item_id"]: r["verdict"] for r in rows}

    async def rule_counts(self) -> list[dict]:
        rows = await self.db.fetch_all(
            "SELECT rule_id, SUM(verdict = 'right') AS right, SUM(verdict = 'wrong') AS wrong, "
            "COUNT(*) AS total FROM feedback_marks GROUP BY rule_id "
            "ORDER BY wrong DESC, total DESC, rule_id"
        )
        return [{"rule_id": r["rule_id"], "right": int(r["right"] or 0), "wrong": int(r["wrong"] or 0),
                 "total": int(r["total"] or 0)} for r in rows]

    async def recent_blocks(self, window_days: int = 7, limit: int = 20) -> list[dict]:
        """The latest blocks and holds, each with its kind, rule id and mark."""
        window_days = max(1, min(int(window_days), 90))
        limit = max(1, min(int(limit), 100))
        rows = await self.db.fetch_all(
            "SELECT id, tool_id, function_name, reason, action, called_at FROM tool_call_audit "
            "WHERE action = 'block' AND called_at >= datetime('now', ?) ORDER BY id DESC LIMIT ?",
            (f"-{window_days} days", limit),
        )
        marks = await self.marks_for("block", [str(r["id"]) for r in rows])
        out = []
        for r in rows:
            kind, rule_id = audit_rule(r)
            out.append({"item_id": str(r["id"]), "item_kind": kind, "rule_id": rule_id,
                        "function_name": r["function_name"], "reason": r["reason"],
                        "called_at": r["called_at"], "mark": marks.get(str(r["id"]))})
        return out


async def _upsert(db: DatabaseConnection, kind: str, item_id: str, rule_id: str, verdict: str) -> None:
    await db.execute(
        "INSERT INTO feedback_marks (item_kind, item_id, rule_id, verdict, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%f', 'now'), strftime('%Y-%m-%dT%H:%M:%f', 'now')) "
        "ON CONFLICT (item_kind, item_id) DO UPDATE SET verdict = excluded.verdict, "
        "rule_id = excluded.rule_id, updated_at = excluded.updated_at",
        (kind, item_id, rule_id, verdict),
    )


async def _sync_disposition(db: DatabaseConnection, item_id: str, verdict: Optional[str]) -> None:
    """A "Wrong" detection mark is the false-positive flag; any other state
    clears it. Leaves the flag (and its time) alone when it already agrees."""
    from securevector.app.database.repositories.threat_intel import ThreatIntelRepository

    row = await db.fetch_one("SELECT metadata FROM threat_intel_records WHERE id = ?", (item_id,))
    if row is None:
        return
    try:
        current = (json.loads(row["metadata"]) or {}).get("disposition") if row["metadata"] else None
    except (TypeError, ValueError, AttributeError):
        current = None
    wanted = "false_positive" if verdict == "wrong" else None
    if current != wanted:
        await ThreatIntelRepository(db).set_disposition(item_id, wanted, sync_mark=False)


async def mark_from_disposition(db: DatabaseConnection, record_id: str, disposition: Optional[str]) -> None:
    """The false-positive flag set from the detail view: a "Wrong" mark;
    restoring the detection clears the mark."""
    try:
        if disposition == "false_positive":
            row = await db.fetch_one("SELECT matched_rules FROM threat_intel_records WHERE id = ?", (record_id,))
            if row is not None:
                await _upsert(db, "detection", str(record_id), detection_rule(row["matched_rules"]), "wrong")
        else:
            await db.execute(
                "DELETE FROM feedback_marks WHERE item_kind = 'detection' AND item_id = ?", (str(record_id),))
    except Exception:  # noqa: BLE001 - no marks table yet (startup order): the flag still stands
        pass


async def backfill_false_positives(conn) -> None:
    """One time, when the table is created: detections a 6.2.0 install
    dismissed as false positives count as "Wrong"."""
    cur = await conn.execute(
        "SELECT id, matched_rules FROM threat_intel_records "
        "WHERE metadata LIKE '%false_positive%' AND json_extract(metadata, '$.disposition') = 'false_positive'")
    for r in await cur.fetchall():
        await conn.execute(
            "INSERT OR IGNORE INTO feedback_marks (item_kind, item_id, rule_id, verdict, created_at, updated_at) "
            "VALUES ('detection', ?, ?, 'wrong', strftime('%Y-%m-%dT%H:%M:%f', 'now'), "
            "strftime('%Y-%m-%dT%H:%M:%f', 'now'))",
            (r[0], detection_rule(r[1])),
        )


async def drop_orphans(db: DatabaseConnection, kind: str) -> None:
    """Remove marks whose item is gone. Called by the delete and retention
    paths of threat records (kind "detection") and audit rows ("block")."""
    try:
        if kind == "detection":
            await db.execute(
                "DELETE FROM feedback_marks WHERE item_kind = 'detection' "
                "AND item_id NOT IN (SELECT id FROM threat_intel_records)")
        else:
            await db.execute(
                "DELETE FROM feedback_marks WHERE item_kind IN ('block', 'hold') "
                "AND CAST(item_id AS INTEGER) NOT IN (SELECT id FROM tool_call_audit)")
    except Exception:  # noqa: BLE001 - no marks table yet: nothing to remove
        pass
