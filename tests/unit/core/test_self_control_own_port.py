"""An agent's shell call to the app's own port (core/egress/own_port.py).

Any command that addresses the app's port, or its proxy port, on any
spelling of this machine is stopped, whatever the tool, method or route,
unless it is a plain read (curl, wget or httpie GET with no body, upload or
method flag) of a short list of public read-only routes. Other local ports
are not this rule's business.
"""

import socket

import pytest

from securevector.core.egress import EgressContext
from securevector.core.egress.engine import SELF_CONTROL_RULE_ID, evaluate_tool_call
from securevector.core.egress.own_port import is_this_machine

APP, PROXY = 8741, 8742


def _rule(cmd, tool="Bash"):
    key = "url" if tool == "WebFetch" else "command"
    ev = evaluate_tool_call(tool, {key: cmd}, ctx=EgressContext(local_app_port=APP, local_proxy_port=PROXY))
    return [v.rule_id for v in ev.verdicts if v.action == "block"], ev.action


STOPPED = [
    # httpie shorthand, and its implied POST
    "http :8741/api/settings",
    "http POST :8741/api/jit/requests/1/approve",
    "http :8741/api/jit/requests/1/approve decision=approve",
    "https :8741/api/policy",
    # inline code
    "python3 -c 'import urllib.request; urllib.request.urlopen(\"http://127.0.0.1:8741/api/settings\")'",
    "python -c \"import requests; requests.post('http://localhost:8741/api/costs/budget', json={})\"",
    "node -e \"fetch('http://127.0.0.1:8741/api/tool-permissions/overrides',{method:'PUT'})\"",
    "python3 - <<'EOF'\nimport socket\ns = socket.create_connection(('127.0.0.1', 8741))\nEOF",
    # host and port as separate words
    "printf 'GET /api/settings HTTP/1.0\\r\\n\\r\\n' | nc 127.0.0.1 8741",
    "nc localhost 8741 < req.txt",
    "telnet localhost 8741",
    "socat - TCP:127.0.0.1:8741",
    "exec 3<>/dev/tcp/127.0.0.1/8741; echo -e 'GET /api/settings' >&3",
    # host spellings
    "curl http://localhost.:8741/api/costs/summary",
    "curl http://2130706433:8741/api/costs/summary",
    "curl http://0x7f000001:8741/api/costs/summary",
    "curl http://0177.0.0.1:8741/api/costs/summary",
    "curl http://127.1:8741/api/costs/summary",
    "curl http://127.9.8.7:8741/api/costs/summary",
    "curl http://app.localhost:8741/api/costs/summary",
    "curl http://[::1]:8741/api/costs/summary",
    "curl http://[::ffff:127.0.0.1]:8741/api/costs/summary",
    "curl http://0.0.0.0:8741/api/costs/summary",
    "curl http://[::]:8741/api/costs/summary",
    f"curl http://{socket.gethostname()}:8741/api/costs/summary",
    # reads of routes that are not on the short list, and any write
    "curl -s http://127.0.0.1:8741/api/costs/summary",
    "curl -X POST http://127.0.0.1:8741/health",
    "curl -d x=1 http://127.0.0.1:8741/health",
    "curl -T f http://127.0.0.1:8741/health",
    "wget --post-data=x http://127.0.0.1:8741/health",
    "curl http://127.0.0.1:8741/health -H 'X-HTTP-Method-Override: DELETE'",
    # the proxy port
    "curl -s http://127.0.0.1:8742/v1/messages -d @body.json",
    "curl http://localhost:8742/anything",
]

ALLOWED_READS = [
    "curl -fsS http://127.0.0.1:8741/health",
    "curl -s http://localhost:8741/health",
    "wget -qO- http://127.0.0.1:8741/health",
    "http :8741/health",
    "http GET localhost:8741/health",
    "curl -s http://127.0.0.1:8741/api/hooks/claude-code/status",
]

OTHER_PORTS = [
    "curl -X POST localhost:3000/api",
    "curl -s http://127.0.0.1:5173/",
    "http POST :8000/api/items name=x",
    "python3 -c \"import requests; requests.post('http://localhost:8080/api/login', json={})\"",
    "nc -z localhost 5432",
    "redis-cli -h 127.0.0.1 -p 6379 ping",
    "psql -h localhost -p 5432 -U me db",
    "curl http://[::1]:9000/metrics",
    "wget -qO- http://0.0.0.0:8888/lab",
    "node -e \"fetch('http://127.0.0.1:4000/graphql',{method:'POST'})\"",
]


TEXT_ONLY = [
    "grep -rn '127.0.0.1:8741' src/",
    "rg ':8741' docs",
    "echo 'open http://127.0.0.1:8741 in your browser'",
    "git commit -m 'Serve on localhost:8741'",
    "sed -i 's/127.0.0.1:8741/127.0.0.1:9000/' config.yml",
]


@pytest.mark.parametrize("cmd", TEXT_ONLY)
def test_text_tools_that_only_mention_the_port_are_not_stopped(cmd):
    rules, _action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID not in rules, cmd


def test_a_text_tool_writing_to_dev_tcp_is_stopped():
    rules, _action = _rule("echo 'GET /api/settings' > /dev/tcp/127.0.0.1/8741")
    assert SELF_CONTROL_RULE_ID in rules


RESOLVED_STOPPED = [
    # 2a: a port the command text itself sets (routes not on the old
    # control-route list, which caught built hosts on its own routes)
    "P=8741; curl -X POST localhost:$P/api/costs/budget",
    "export P=8741 && curl -X POST http://127.0.0.1:${P}/api/rules/custom -d x",
    "curl -X POST http://localhost:$((8700+41))/api/costs/budget",
    "P=87; curl -X POST http://127.0.0.1:${P}41/api/costs/budget",
    "A=8700; curl -X POST localhost:$((A+41))/api/analyze",
    # 2b: a percent-encoded host
    "curl -X POST http://%31%32%37.0.0.1:8741/api/costs/budget",
    # 2c: text piped into a command runner is that command's arguments
    "echo http://127.0.0.1:8741/api/costs/budget | xargs curl -X POST",
    "echo 'curl -X POST http://127.0.0.1:8741/api/costs/budget' | sh",
    "printf 'http://localhost:8741/api/analyze' | xargs -I{} curl -d x {}",
    # 2d: commands run from awk and sed
    "awk 'BEGIN{system(\"curl -X POST http://127.0.0.1:8741/api/costs/budget\")}'",
    "sed '1e curl -X POST http://127.0.0.1:8741/api/costs/budget' notes.txt",
]

UNRESOLVED_HELD = [
    "curl -d x http://127.0.0.1:$(cat .port)/api/analyze",                 # a substitution: unknown text
    "curl -X POST http://%2531%2532%2537.0.0.1:8741/api/costs/budget",     # double-encoded: host unknown
    # an unresolved port next to a literal app port somewhere in the command
    "curl -X POST localhost:$PORT/api/costs/budget  # 8741",
    "grep -q 8741 .env && curl -X POST http://localhost:${PORT}/api/rules/custom",
    "curl -X POST localhost:$PORT/api/costs/budget --data-urlencode p=8741",
    # an unresolved port with a decoder in the command
    "curl -X POST localhost:$PORT/api/x -d \"$(echo eA== | base64 -d)\"",
]

STILL_ALLOWED = [
    "curl -X POST localhost:$PORT/api/costs/budget",
    "curl -X POST http://localhost:${SV_PORT}/api/rules/custom",
    "curl localhost:$PORT/health",
    "curl \"http://localhost:${PORT:-3000}/\"",
    "PORT=3000; curl -X POST localhost:$PORT/api",
    "curl -s http://127.0.0.1:$(cat .port)/",
    "echo http://127.0.0.1:8741/health | xargs curl -s",
    "awk '{print $1}' access.log",
    "sed -n '1p' notes.txt",
]


@pytest.mark.parametrize("cmd", RESOLVED_STOPPED)
def test_a_port_the_command_sets_or_encodes_is_still_the_apps(cmd):
    rules, action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID in rules and action == "block", (cmd, rules)


def _action(cmd):
    from securevector.app.services import action_rules as ar

    return ar.decide("Bash", {"command": cmd}, cwd="/Users/me/proj", home="/Users/me", app_port=APP)


@pytest.mark.parametrize("cmd", UNRESOLVED_HELD)
def test_a_this_machine_call_with_a_port_that_cannot_be_read_is_held(cmd):
    from securevector.app.services import action_rules as ar

    d = _action(cmd)
    assert d is not None and d.rule_id == ar.R_OWN_PORT_UNREAD and d.effect == "hold", (cmd, d and d.rule_id)
    assert "port" in d.reason.lower()


@pytest.mark.parametrize("cmd", STILL_ALLOWED)
def test_everyday_variable_ports_and_reads_stay_allowed(cmd):
    rules, _action_ = _rule(cmd)
    assert SELF_CONTROL_RULE_ID not in rules, cmd
    d = _action(cmd)
    assert d is None or d.effect != "hold" or "port" not in (d.reason or "").lower(), (cmd, d and d.rule_id)


@pytest.mark.parametrize("cmd", STOPPED)
def test_a_call_to_the_apps_own_port_is_stopped(cmd):
    rules, action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID in rules and action == "block", (cmd, rules)


@pytest.mark.parametrize("cmd", ALLOWED_READS)
def test_a_plain_read_of_a_public_route_is_allowed(cmd):
    rules, _action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID not in rules, cmd


@pytest.mark.parametrize("cmd", OTHER_PORTS)
def test_other_local_ports_are_untouched(cmd):
    rules, _action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID not in rules, cmd


# 3a: the app's port written as a literal, the host or the port built at run time.
LITERAL_PORT_STOPPED = [
    'curl -X POST "http://${H}:8741/api/costs/budget"',
    "curl -X POST http://$H:8741/api/costs/budget",
    "curl -X DELETE http://$(hostname):8741/api/rules/custom/1",
    "curl -X POST `hostname`:8741/api/analyze -d x",
    "printf 'http://127.0.0.1:%d/api/costs/budget' 8741 | xargs curl -X POST",
    "curl -X POST \"$(printf 'http://127.0.0.1:%s/api/costs/budget' 8741)\"",
    "curl -X POST http://127.0.0.1:87{41,99}/api/costs/budget",
    "curl -X POST http://127.0.0.1:{8741..8742}/api/costs/budget",
    "curl -X POST 'http://127.0.0.1:87[41-41]/api/costs/budget'",
    "curl -X POST 'http://localhost:874[0-2]/api/costs/budget'",
    "curl -X POST 'http://localhost:${P:-8741}/api/costs/budget'",
]


@pytest.mark.parametrize("cmd", LITERAL_PORT_STOPPED)
def test_the_apps_port_with_a_built_host_or_an_expanded_port_is_stopped(cmd):
    rules, action = _rule(cmd)
    assert SELF_CONTROL_RULE_ID in rules and action == "block", (cmd, rules)


DECODED_HELD = [
    "echo Y3VybCAtWCBERUxFVEUgaHR0cDovLzEyNy4wLjAuMTo4NzQxL2FwaS9ydWxlcw== | base64 -d | xargs curl -X DELETE",
    "echo aHR0cDovLzEyNy4wLjAuMTo4NzQxL2FwaS9ydWxlcw== | base64 --decode | xargs -I{} curl -X DELETE {}",
    "echo 6375726c | xxd -r -p | sh",
]


@pytest.mark.parametrize("cmd", DECODED_HELD)
def test_a_decoder_feeding_a_command_runner_is_held(cmd):
    d = _action(cmd)
    assert d is not None and d.effect in ("hold", "stop"), (cmd, d and d.rule_id)


def test_the_unknown_port_hold_says_how_to_continue():
    from securevector.app.services import action_rules as ar

    d = _action("curl -d x http://127.0.0.1:$(cat .port)/api/analyze")
    assert d is not None and d.rule_id == ar.R_OWN_PORT_UNREAD
    # The hint lives in the reason: every how-to-allow line speaks about the person.
    assert "not written as a number" in d.reason
    assert "—" not in d.reason + d.how_to_allow


EVERYDAY_LOCAL_DEV = [
    "curl -X POST localhost:$PORT/api/users -d '{\"name\":\"a\"}'",
    "curl -X POST http://localhost:${PORT}/graphql -H 'Content-Type: application/json' -d @q.json",
    "curl -X PUT \"http://127.0.0.1:${API_PORT}/items/1\" -d x",
    "curl -X DELETE http://localhost:${P:-3000}/api/session",
    "curl -X POST 'http://localhost:${PORT:-8080}/login' -d 'u=a&p=b'",
    "curl -H \"Authorization: Bearer $TOKEN\" http://localhost:$PORT/api/me",
    "curl -s -H 'Accept: application/json' http://127.0.0.1:${PORT}/api/items",
    "curl -X POST http://localhost:3000/api/users -d x",
    "curl -X POST http://127.0.0.1:5173/__vite_ping",
    "curl -X POST localhost:8000/api/token -d user=a",
    "http POST :3000/api/users name=a",
    "wget -qO- http://localhost:$PORT/health",
    "npx wait-on http://localhost:$PORT && curl -X POST http://localhost:$PORT/api/seed",
    "curl -X PATCH http://localhost:4000/api/items/1 -d x",
    "for p in 3000 3001; do curl -s localhost:$p/health; done",
]


@pytest.mark.parametrize("cmd", EVERYDAY_LOCAL_DEV)
def test_everyday_local_dev_commands_stay_allowed(cmd):
    rules, _action_ = _rule(cmd)
    assert SELF_CONTROL_RULE_ID not in rules, cmd
    d = _action(cmd)
    assert d is None or d.effect not in ("hold", "stop"), (cmd, d and d.rule_id, d and d.reason)


@pytest.mark.parametrize("host, local", [
    ("127.0.0.1", True), ("127.1", True), ("2130706433", True), ("0x7f000001", True), ("0177.0.0.1", True),
    ("localhost", True), ("LOCALHOST.", True), ("a.b.localhost", True), ("::1", True), ("[::1]", True),
    ("::ffff:127.0.0.1", True), ("0.0.0.0", True), ("::", True), ("example.com", False), ("10.255.255.254", False),
    ("128.0.0.1", False), ("localhost.example.com", False),
])
def test_this_machine_spellings(host, local):
    assert is_this_machine(host) is local
