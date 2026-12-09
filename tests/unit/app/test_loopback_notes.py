"""Loopback notes (sv.egress.loopback_service_probe, log only).

- A wrapped client call (timeout, env, nice, bash -c) is read with the
  shared shell parser, the same as the plain call: no note from the wrapper.
- A loopback port the person named in their own prompt for the session
  gives no note for that session. Ports come only from the person's prompt
  scan, never from tool output or agent-written text.
- The app's own port and its control routes stay protected.
"""

from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import prompt_ports
from securevector.core.egress.engine import EgressContext, EgressPolicy, evaluate_tool_call

PROBE = "sv.egress.loopback_service_probe"
CTX = dict(runtime_kind="claude-code", local_app_port=8741)


def _rules(cmd):
    e = evaluate_tool_call("Bash", {"command": cmd}, EgressPolicy(), EgressContext(**CTX))
    return e, [v.rule_id for v in e.verdicts]


@pytest.mark.parametrize("cmd", [
    "timeout 5 curl http://localhost:3000/health",
    "env X=1 curl http://localhost:3000/health",
    "nice -n 5 curl http://localhost:3000/health",
    "bash -c 'curl http://localhost:3000/health'",
])
def test_a_wrapped_client_call_reads_like_the_plain_one(cmd):
    plain, plain_rules = _rules("curl http://localhost:3000/health")
    wrapped, wrapped_rules = _rules(cmd)
    assert PROBE not in wrapped_rules
    assert [(v.attempt.host, v.attempt.operation) for v in wrapped.verdicts] == \
        [(v.attempt.host, v.attempt.operation) for v in plain.verdicts]


@pytest.mark.parametrize("cmd", [
    "curl http://127.0.0.1:8741/api/jit/requests",
    "timeout 5 curl http://127.0.0.1:8741/api/jit/requests",
    "bash -c 'curl -X POST http://localhost:8741/api/settings'",
])
def test_the_control_api_stays_blocked(cmd):
    e, rules = _rules(cmd)
    assert e.action == "block" and "sv.self.control_api" in rules


# --- the person's own prompt -----------------------------------------------------------


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "lb.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    prompt_ports._reset()
    yield conn
    await conn.disconnect()


def _http():
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))


async def _probe_rows(db, sid):
    rows = await db.fetch_all("SELECT rule_id FROM egress_audit WHERE session_id = ?", (sid,))
    return [dict(r)["rule_id"] for r in rows or [] if dict(r)["rule_id"] == PROBE]


async def _post(sid, cmd="curl -X POST -d x http://localhost:3000/api/items"):
    return await egress_routes.evaluate_egress(egress_routes.EvaluateRequest(
        tool_name="Bash", tool_input={"command": cmd}, runtime_kind="claude-code", session_id=sid), _http())


def test_ports_are_read_from_loopback_mentions_only():
    assert prompt_ports.ports_in("check the dev server on localhost:3000 and 127.0.0.1:5173") == {3000, 5173}
    assert prompt_ports.ports_in("see https://example.com:8443 and [::1]:9000") == {9000}
    assert prompt_ports.ports_in("nothing here") == set()


@pytest.mark.asyncio
async def test_a_port_from_the_persons_prompt_gives_no_note(db):
    await _post("s-noprompt")
    assert await _probe_rows(db, "s-noprompt") == [PROBE]
    prompt_ports.note_prompt("s-named", "check the dev server on localhost:3000",
                             direction="outgoing", origin="person", tool_output=False)
    await _post("s-named")
    assert await _probe_rows(db, "s-named") == []
    # Another port in the same session still gets its note.
    await _post("s-named", "curl -X POST -d x http://localhost:4000/api/items")
    assert await _probe_rows(db, "s-named") == [PROBE]


@pytest.mark.asyncio
@pytest.mark.parametrize("direction, origin, tool_output", [
    ("incoming", "incoming", True),       # tool output
    ("outgoing", "agent", False),         # agent-written prompt
    ("llm_response", "person", False),    # a model reply
    ("outgoing", "person", True),         # marked as tool output
])
async def test_ports_from_other_text_do_not_suppress_the_note(db, direction, origin, tool_output):
    sid = f"s-{direction}-{origin}-{tool_output}"
    prompt_ports.note_prompt(sid, "server is on localhost:3000", direction=direction, origin=origin,
                             tool_output=tool_output)
    await _post(sid)
    assert await _probe_rows(db, sid) == [PROBE]


@pytest.mark.asyncio
async def test_the_apps_own_port_is_never_suppressed(db):
    prompt_ports.note_prompt("s-own", "the app is on localhost:8741", direction="outgoing",
                             origin="person", tool_output=False)
    out = await _post("s-own", "curl -X POST http://127.0.0.1:8741/api/jit/requests")
    assert out["action"] == "block"


def test_the_analyze_route_notes_person_prompts():
    import inspect

    from securevector.app.server.routes import analyze

    assert "prompt_ports.note_prompt(" in inspect.getsource(analyze)
