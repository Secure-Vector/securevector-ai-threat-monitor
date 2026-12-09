""""Was this right?" marks (story item A7): a person marks a detection, a
block or a hold as right or wrong; the app keeps a per-rule count. Local
only, never changes enforcement."""

import asyncio
import json
import uuid
from pathlib import Path

import pytest

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import run_migrations

SRC = Path(__file__).resolve().parents[3] / "src" / "securevector"


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def db(tmp_path):
    from securevector.app.database.migrations import ensure_feedback_marks_table

    d = DatabaseConnection(tmp_path / "t.db")
    run(run_migrations(d))
    run(ensure_feedback_marks_table(d))
    yield d
    run(d.disconnect())


def _repo(db):
    from securevector.app.database.repositories.feedback_marks import FeedbackMarksRepository

    return FeedbackMarksRepository(db)


def _detection(db, matched, created_at=None):
    rid = str(uuid.uuid4())
    run(db.execute(
        "INSERT INTO threat_intel_records (id, text_hash, text_length, is_threat, risk_score, confidence, "
        "matched_rules, processing_time_ms, created_at) VALUES (?, 'h', 1, 1, 80, 0.9, ?, 1, "
        "COALESCE(?, CURRENT_TIMESTAMP))",
        (rid, json.dumps(matched), created_at)))
    return rid


def _audit(db, tool_id, fn, action="block", reason=None):
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository

    run(CustomToolsRepository(db).log_tool_call_audit(tool_id, fn, action, reason=reason))
    row = run(db.fetch_one("SELECT MAX(id) AS id FROM tool_call_audit"))
    return str(row["id"])


# --- storage ---------------------------------------------------------------------------------


def test_mark_set_replace_and_clear(db):
    repo = _repo(db)
    did = _detection(db, [{"rule_id": "sv_community_ignore_prev"}])
    m = run(repo.set_mark("detection", did, "right"))
    assert m["rule_id"] == "sv_community_ignore_prev" and m["verdict"] == "right"
    m2 = run(repo.set_mark("detection", did, "wrong"))
    rows = run(db.fetch_all("SELECT * FROM feedback_marks"))
    assert len(rows) == 1 and rows[0]["verdict"] == "wrong"
    assert m2["created_at"] == m["created_at"]
    assert run(repo.clear_mark("detection", did)) is True
    assert run(db.fetch_all("SELECT * FROM feedback_marks")) == []


def test_bad_verdict_or_kind_is_refused(db):
    repo = _repo(db)
    did = _detection(db, [{"rule_id": "r1"}])
    with pytest.raises(ValueError):
        run(repo.set_mark("detection", did, "maybe"))
    with pytest.raises(ValueError):
        run(repo.set_mark("other", did, "right"))


def test_an_unknown_item_cannot_be_marked(db):
    repo = _repo(db)
    assert run(repo.set_mark("detection", "nope", "wrong")) is None
    assert run(repo.set_mark("block", "999999", "wrong")) is None
    allowed = _audit(db, "Read", "Read", action="allow")
    assert run(repo.set_mark("block", allowed, "wrong")) is None


def test_detection_rule_id_is_the_id_the_row_carries(db):
    repo = _repo(db)
    ml = _detection(db, [{"rule_id": "sv_guardian_model", "source": "model"}])
    legacy = _detection(db, [{"id": "legacy_rule"}])
    none = _detection(db, [])
    assert run(repo.set_mark("detection", ml, "wrong"))["rule_id"] == "sv_guardian_model"
    assert run(repo.set_mark("detection", legacy, "wrong"))["rule_id"] == "legacy_rule"
    assert run(repo.set_mark("detection", none, "wrong"))["rule_id"] == "unmatched"


def test_block_and_hold_rule_ids_come_from_the_audit_row(db):
    repo = _repo(db)
    stop = _audit(db, "Bash", "Bash", reason="sv.action.delete_outside_workspace (stop): rm outside")
    hold = _audit(db, "Bash", "Bash", reason="sv.action.push_main (hold): push to main")
    seq = _audit(db, "sv.call_rule", "cred_then_net", reason="Credential read, then network send: held.")
    perm = _audit(db, "mcp:github:delete_repo", "delete_repo", reason="Tool permission: blocked")
    a = run(repo.set_mark("block", stop, "right"))
    assert (a["item_kind"], a["rule_id"]) == ("block", "sv.action.delete_outside_workspace")
    b = run(repo.set_mark("block", hold, "wrong"))
    assert (b["item_kind"], b["rule_id"]) == ("hold", "sv.action.push_main")
    c = run(repo.set_mark("hold", seq, "wrong"))
    assert (c["item_kind"], c["rule_id"]) == ("hold", "cred_then_net")
    d = run(repo.set_mark("block", perm, "right"))
    assert (d["item_kind"], d["rule_id"]) == ("block", "mcp:github:delete_repo")
    # Clearing works whichever audit kind the page names.
    assert run(repo.clear_mark("block", hold)) is True


def test_rule_counts_sorted_by_wrong(db):
    repo = _repo(db)
    for verdict in ("wrong", "wrong", "right"):
        run(repo.set_mark("detection", _detection(db, [{"rule_id": "noisy"}]), verdict))
    run(repo.set_mark("detection", _detection(db, [{"rule_id": "quiet"}]), "right"))
    run(repo.set_mark("detection", _detection(db, [{"rule_id": "one"}]), "wrong"))
    counts = run(repo.rule_counts())
    assert counts[0] == {"rule_id": "noisy", "right": 1, "wrong": 2, "total": 3}
    assert [c["rule_id"] for c in counts] == ["noisy", "one", "quiet"]


def test_marks_for_items(db):
    repo = _repo(db)
    a = _detection(db, [{"rule_id": "r"}])
    b = _detection(db, [{"rule_id": "r"}])
    run(repo.set_mark("detection", a, "wrong"))
    assert run(repo.marks_for("detection", [a, b])) == {a: "wrong"}


# --- cleanup paths remove marks like other user data -----------------------------------------


def test_threat_record_deletes_remove_their_marks(db):
    from securevector.app.database.repositories.threat_intel import ThreatIntelRepository

    repo, ti = _repo(db), ThreatIntelRepository(db)
    a, b, c = (_detection(db, [{"rule_id": "r"}]) for _ in range(3))
    old = _detection(db, [{"rule_id": "r"}], created_at="2000-01-01T00:00:00")
    blk = _audit(db, "Bash", "Bash", reason="sv.action.x (stop): y")
    for i in (a, b, c, old):
        run(repo.set_mark("detection", i, "wrong"))
    run(repo.set_mark("block", blk, "wrong"))
    run(ti.delete_by_ids([a]))
    assert set(run(repo.marks_for("detection", [a, b, c, old]))) == {b, c, old}
    run(ti.delete_older_than(30))
    assert set(run(repo.marks_for("detection", [b, c, old]))) == {b, c}
    run(ti.delete_all())
    assert run(repo.marks_for("detection", [b, c])) == {}
    assert run(repo.marks_for("block", [blk])) == {blk: "wrong"}


def test_audit_deletes_remove_their_marks(db):
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository

    repo, ct = _repo(db), CustomToolsRepository(db)
    a = _audit(db, "Bash", "Bash", reason="sv.action.x (stop): y")
    b = _audit(db, "Bash", "Bash", reason="sv.action.x (hold): y")
    det = _detection(db, [{"rule_id": "r"}])
    run(repo.set_mark("block", a, "wrong"))
    run(repo.set_mark("block", b, "right"))
    run(repo.set_mark("detection", det, "right"))
    run(ct.delete_audit_entries([int(a)]))
    assert run(repo.marks_for("block", [a, b])) == {b: "right"}
    run(db.execute("UPDATE tool_call_audit SET called_at = '2000-01-01 00:00:00' WHERE id = ?", (int(b),)))
    run(ct.cleanup_old_audit_records(30))
    assert run(repo.marks_for("block", [b])) == {}
    assert run(repo.marks_for("detection", [det])) == {det: "right"}


# --- upgrade from a 6.2.0 database ------------------------------------------------------------


def test_a_620_database_upgrades_and_keeps_its_rows(tmp_path):
    from securevector.app.database.migrations import init_database_schema

    d = DatabaseConnection(tmp_path / "old.db")
    run(init_database_schema(d))
    # 6.2.0 shape: everything but the marks table.
    run(d.execute("DROP TABLE feedback_marks"))
    did = _detection(d, [{"rule_id": "kept_rule"}])
    aid = _audit(d, "Bash", "Bash", reason="sv.action.x (stop): y")
    run(d.disconnect())

    d = DatabaseConnection(tmp_path / "old.db")
    run(init_database_schema(d))
    assert run(d.fetch_one("SELECT COUNT(*) AS n FROM threat_intel_records WHERE id = ?", (did,)))["n"] == 1
    assert run(d.fetch_one("SELECT COUNT(*) AS n FROM tool_call_audit WHERE id = ?", (int(aid),)))["n"] == 1
    run(_repo(d).set_mark("detection", did, "wrong"))
    run(d.disconnect())

    # Marks are kept across a later restart or upgrade.
    d = DatabaseConnection(tmp_path / "old.db")
    run(init_database_schema(d))
    assert run(_repo(d).marks_for("detection", [did])) == {did: "wrong"}
    run(d.disconnect())


# --- marks never change enforcement and never leave the machine ------------------------------


def test_a_hundred_wrong_marks_leave_the_decision_unchanged(db):
    from securevector.app.services import action_rules as ar

    call = ("Bash", {"command": "rm -rf /etc/hosts.d"})
    kw = dict(cwd="/Users/u/w/app", home="/Users/u")
    before = ar.decide(*call, **kw)
    assert before is not None
    repo = _repo(db)
    for _ in range(100):
        aid = _audit(db, "Bash", "Bash", reason=f"{before.rule_id} (stop): x")
        run(repo.set_mark("block", aid, "wrong"))
    assert run(repo.rule_counts())[0] == {"rule_id": before.rule_id, "right": 0, "wrong": 100, "total": 100}
    after = ar.decide(*call, **kw)
    assert (after.rule_id, after.effect) == (before.rule_id, before.effect)


ALLOWED = {
    "app/database/migrations.py",
    "app/database/repositories/feedback_marks.py",
    "app/database/repositories/threat_intel.py",
    "app/database/repositories/custom_tools.py",
    "app/server/routes/feedback.py",
}


def test_only_the_marks_code_reads_the_table():
    """Not in cloud sync, the Live Runs export, telemetry or any rule path."""
    found = {
        str(p.relative_to(SRC))
        for p in SRC.rglob("*.py")
        if "feedback_marks" in p.read_text(encoding="utf-8", errors="ignore")
    }
    assert found == ALLOWED


# --- routes -----------------------------------------------------------------------------------


@pytest.fixture
def client(db):
    from fastapi.testclient import TestClient

    from securevector.app.database import connection as db_module
    from securevector.app.server.app import create_app
    from securevector.app.server.routes import _person

    old = db_module._db
    db_module._db = db
    app = create_app()

    async def _ok():
        return None

    app.dependency_overrides[_person.person_token] = _ok
    try:
        with TestClient(app, base_url="http://127.0.0.1:8741", client=("127.0.0.1", 50000)) as c:
            yield c
    finally:
        db_module._db = old


def test_routes_set_read_and_clear(client, db):
    did = _detection(db, [{"rule_id": "sv_r1"}])
    res = client.put("/api/feedback/marks", json={"item_kind": "detection", "item_id": did, "verdict": "wrong"})
    assert res.status_code == 200 and res.json()["rule_id"] == "sv_r1"
    assert client.get("/api/feedback/marks", params={"item_kind": "detection", "ids": did}).json() == \
        {"marks": {did: "wrong"}}
    assert client.get("/api/feedback/rules").json() == \
        {"rules": [{"rule_id": "sv_r1", "right": 0, "wrong": 1, "total": 1}]}
    deleted = client.delete(f"/api/feedback/marks/detection/{did}")
    assert deleted.status_code == 200
    assert client.get("/api/feedback/rules").json() == {"rules": []}


def test_routes_refuse_unknown_items_and_bad_verdicts(client, db):
    did = _detection(db, [{"rule_id": "r"}])
    assert client.put("/api/feedback/marks",
                      json={"item_kind": "detection", "item_id": "nope", "verdict": "wrong"}).status_code == 404
    assert client.put("/api/feedback/marks",
                      json={"item_kind": "detection", "item_id": did, "verdict": "maybe"}).status_code == 422


def test_recent_blocks_list_carries_kind_rule_and_mark(client, db):
    a = _audit(db, "Bash", "Bash", reason="sv.action.push_main (hold): push to main")
    _audit(db, "Read", "Read", action="allow")
    client.put("/api/feedback/marks", json={"item_kind": "block", "item_id": a, "verdict": "right"})
    rows = client.get("/api/feedback/recent-blocks").json()["items"]
    assert len(rows) == 1
    r = rows[0]
    assert (r["item_id"], r["item_kind"], r["rule_id"], r["mark"]) == (a, "hold", "sv.action.push_main", "right")


def test_write_routes_use_the_token_and_caller_check_without_a_prompt():
    from securevector.app.server.routes import feedback

    for route in feedback.router.routes:
        names = [getattr(d.call, "__name__", "") for d in route.dependant.dependencies]
        if route.methods & {"PUT", "DELETE", "POST"}:
            assert "person_token" in names and "person_confirmed" not in names, route.path
        else:
            assert "person_token" not in names


# --- round 2: the real retention paths ---------------------------------------------------------


def test_startup_retention_removes_old_detection_marks(client, db):
    from securevector.app.database.migrations import cleanup_old_event_records

    old = _detection(db, [{"rule_id": "aged"}], created_at="2000-01-01 00:00:00")
    new = _detection(db, [{"rule_id": "aged"}])
    for i in (old, new):
        client.put("/api/feedback/marks", json={"item_kind": "detection", "item_id": i, "verdict": "wrong"})
    assert client.get("/api/feedback/rules").json()["rules"][0]["total"] == 2
    run(cleanup_old_event_records(db))
    assert run(_repo(db).marks_for("detection", [old, new])) == {new: "wrong"}
    assert client.get("/api/feedback/rules").json()["rules"] == [
        {"rule_id": "aged", "right": 0, "wrong": 1, "total": 1}]


def test_startup_audit_retention_removes_old_block_marks(client, db):
    from securevector.app.database.migrations import cleanup_old_audit_records

    a = _audit(db, "Bash", "Bash", reason="sv.action.x (stop): y")
    client.put("/api/feedback/marks", json={"item_kind": "block", "item_id": a, "verdict": "wrong"})
    run(db.execute("UPDATE tool_call_audit SET called_at = '2000-01-01 00:00:00' WHERE id = ?", (int(a),)))
    run(cleanup_old_audit_records(db))
    assert client.get("/api/feedback/rules").json()["rules"] == []


# --- round 2: "Wrong" and the false-positive flag are one fact ----------------------------------


def _disposition(db, rid):
    from securevector.app.database.repositories.threat_intel import ThreatIntelRepository

    rec = run(ThreatIntelRepository(db).get_by_id(rid))
    return (rec.metadata or {}).get("disposition")


def test_wrong_mark_sets_the_false_positive_flag_and_clearing_clears_it(db):
    repo = _repo(db)
    did = _detection(db, [{"rule_id": "r"}])
    run(repo.set_mark("detection", did, "wrong"))
    assert _disposition(db, did) == "false_positive"
    run(repo.set_mark("detection", did, "right"))
    assert _disposition(db, did) is None
    run(repo.set_mark("detection", did, "wrong"))
    run(repo.clear_mark("detection", did))
    assert _disposition(db, did) is None


def test_false_positive_flag_sets_the_wrong_mark_and_restore_clears_it(db):
    from securevector.app.database.repositories.threat_intel import ThreatIntelRepository

    ti, repo = ThreatIntelRepository(db), _repo(db)
    did = _detection(db, [{"rule_id": "fp_rule"}])
    run(ti.set_disposition(did, "false_positive"))
    assert run(repo.marks_for("detection", [did])) == {did: "wrong"}
    assert run(repo.rule_counts()) == [{"rule_id": "fp_rule", "right": 0, "wrong": 1, "total": 1}]
    run(ti.set_disposition(did, None))
    assert run(repo.marks_for("detection", [did])) == {}
    # The flag itself behaves as before: stored in metadata with its time.
    run(ti.set_disposition(did, "false_positive"))
    meta = run(ti.get_by_id(did)).metadata
    assert meta["disposition"] == "false_positive" and meta["dispositioned_at"]


def test_false_positives_from_620_count_as_wrong_after_the_upgrade(tmp_path):
    from securevector.app.database.migrations import init_database_schema

    d = DatabaseConnection(tmp_path / "old.db")
    run(init_database_schema(d))
    run(d.execute("DROP TABLE feedback_marks"))
    fp = _detection(d, [{"rule_id": "old_fp"}])
    run(d.execute("UPDATE threat_intel_records SET metadata = ? WHERE id = ?",
                  (json.dumps({"disposition": "false_positive", "dispositioned_at": "2026-11-01T00:00:00Z"}), fp)))
    _detection(d, [{"rule_id": "old_fp"}])  # not dismissed
    run(d.disconnect())

    d = DatabaseConnection(tmp_path / "old.db")
    run(init_database_schema(d))
    assert run(_repo(d).rule_counts()) == [{"rule_id": "old_fp", "right": 0, "wrong": 1, "total": 1}]
    assert run(_repo(d).marks_for("detection", [fp])) == {fp: "wrong"}
    run(d.disconnect())
