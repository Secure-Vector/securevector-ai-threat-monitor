"""
LLM proxy process lifecycle: spawn output handling, pid file, leftover
proxies from a previous app session, status truthfulness, stop and the
app-exit path. Processes and port checks are fakes; nothing is started.
"""

import asyncio
import inspect
import io
import json
import stat
import subprocess
import threading
import time

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from securevector.app.server.routes import proxy as routes

PORT = 18742


class FakeProcess:
    """Stands in for subprocess.Popen. Fills any PIPE it is given with
    output, the way a chatty proxy writes to stderr."""

    output = b"INFO proxied a request\n" * 2000
    started = []

    def __init__(self, cmd, **kw):
        self.cmd = list(cmd)
        self.kw = kw
        self.pid = 5000 + len(FakeProcess.started)
        self.returncode = None
        self.terminated = False
        self.killed = False
        self.stdout = io.BytesIO(self.output) if kw.get("stdout") == subprocess.PIPE else None
        self.stderr = io.BytesIO(self.output) if kw.get("stderr") == subprocess.PIPE else None
        FakeProcess.started.append(self)
        LIVE[self.pid] = (f"start-{self.pid}", " ".join(self.cmd))

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0
        LIVE.pop(self.pid, None)

    def kill(self):
        self.killed = True
        self.returncode = -9
        LIVE.pop(self.pid, None)

    def wait(self, timeout=None):
        return self.returncode


LIVE: dict = {}  # pid -> (start time, command line)
PORT_TAKEN = {"value": False}
HEALTHY = {"value": True}
SIGNALS: list = []
PS_THREADS: list = []


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    FakeProcess.started = []
    LIVE.clear()
    PORT_TAKEN["value"] = False
    HEALTHY["value"] = True
    SIGNALS.clear()
    PS_THREADS.clear()
    # No test may reach a real database or config, on any platform.
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))
    saved = {k: getattr(routes, k) for k in (
        "_llm_proxy_process", "_current_provider", "_current_integration",
        "_proxy_running_in_process", "_started_with_openclaw", "_multi_mode")}
    monkeypatch.setenv("SV_PROXY_PORT", str(PORT))
    monkeypatch.setattr(routes.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(routes, "_is_port_in_use", lambda port: PORT_TAKEN["value"] or any(
        p.poll() is None for p in FakeProcess.started))
    def identity(pid):
        PS_THREADS.append(threading.current_thread() is threading.main_thread())
        return LIVE.get(pid)

    monkeypatch.setattr(routes, "_process_identity", identity)
    monkeypatch.setattr(routes, "_proxy_healthy", lambda port: HEALTHY["value"])
    monkeypatch.setattr(routes, "_pid_file_path", lambda: tmp_path / "llm-proxy.pid")
    monkeypatch.setattr(routes, "_proxy_log_path", lambda: tmp_path / "logs" / "llm-proxy.log")
    (tmp_path / "logs").mkdir()

    def fake_kill(pid, sig):
        SIGNALS.append((pid, sig))
        LIVE.pop(pid, None)

    monkeypatch.setattr(routes.os, "kill", fake_kill)
    reverted = []
    import securevector.app.main as app_main
    monkeypatch.setattr(app_main, "revert_provider_proxy",
                        lambda name, quiet=False: reverted.append(name))
    routes._llm_proxy_process = None
    routes._proxy_running_in_process = False
    routes._started_with_openclaw = False
    routes._multi_mode = False
    yield {"tmp": tmp_path, "reverted": reverted}
    for k, v in saved.items():
        setattr(routes, k, v)


def _status():
    return asyncio.run(routes.get_proxy_status())


def _start(**kw):
    req = routes.StartProxyRequest(**kw)
    return asyncio.run(routes.start_proxy(req, http_request=None))


def _wait_until(cond, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


# ---------------------------------------------------------------------------
# F1: subprocess output never goes to an unread pipe
# ---------------------------------------------------------------------------

class TestSpawnOutput:

    @pytest.mark.parametrize("how", ["auto", "route"])
    def test_spawn_uses_devnull_and_passes_the_log_path(self, how, sandbox):
        if how == "auto":
            assert routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "openai")
        else:
            assert _start(provider="openai")["status"] == "started"
        kw = FakeProcess.started[-1].kw
        assert kw["stdout"] == subprocess.DEVNULL and kw["stderr"] == subprocess.DEVNULL
        assert kw["env"]["SV_PROXY_LOG_FILE"] == str(sandbox["tmp"] / "logs" / "llm-proxy.log")

    def test_no_log_location_means_no_log_path(self, monkeypatch):
        monkeypatch.setattr(routes, "_proxy_log_path", lambda: None)
        routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "openai")
        kw = FakeProcess.started[-1].kw
        assert kw["stdout"] == subprocess.DEVNULL and kw["stderr"] == subprocess.DEVNULL
        assert "SV_PROXY_LOG_FILE" not in kw.get("env", {})


class TestChildLog:
    """The proxy child writes its own log; the app holds no pipe to it."""

    @pytest.fixture
    def child_log(self, tmp_path):
        import logging
        from securevector.integrations import openclaw_llm_proxy as proxy_mod
        path = tmp_path / "child" / "llm-proxy.log"
        path.parent.mkdir()
        handler = proxy_mod.configure_child_logging(str(path))
        yield path, handler
        logging.getLogger().removeHandler(handler)
        handler.stream = None  # a test may have swapped in a broken stream
        handler.close()

    def test_child_log_is_capped_and_owner_only(self, child_log):
        import logging
        path, _ = child_log
        line = "x" * 1023
        log = logging.getLogger("securevector.integrations.openclaw_llm_proxy")
        for _ in range(12 * 1024):
            log.info(line)
        assert path.stat().st_size <= 5 * 1024 * 1024
        backup = path.with_name(path.name + ".1")
        assert backup.exists() and backup.stat().st_size <= 5 * 1024 * 1024
        assert not path.with_name(path.name + ".2").exists()
        for f in (path, backup):
            assert stat.S_IMODE(f.stat().st_mode) == 0o600

    def test_logging_failure_never_fails_a_request(self, child_log, monkeypatch):
        import httpx
        from unittest.mock import AsyncMock
        from starlette.requests import Request
        from securevector.integrations.openclaw_llm_proxy import LLMProxy
        _, handler = child_log

        class _Broken:
            def write(self, *_):
                raise BrokenPipeError(32, "Broken pipe")

            def flush(self):
                raise BrokenPipeError(32, "Broken pipe")

        handler.stream = _Broken()
        monkeypatch.setattr(handler, "_open", lambda: _Broken())

        def upstream(request):
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

        p = LLMProxy(target_url="https://api.openai.com", provider="openai", skip_url_validation=True)
        p._http_client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        p.scan_message = AsyncMock(return_value={"is_threat": False})
        p.check_settings = AsyncMock(return_value={"scan_llm_responses": False, "block_threats": False})
        p._check_budget = AsyncMock(return_value={"over_budget": False})
        p._record_cost = AsyncMock()
        body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}).encode()

        async def receive():
            return {"type": "http.request", "body": body}

        req = Request({"type": "http", "method": "POST", "path": "/v1/chat/completions",
                       "query_string": b"", "headers": []}, receive)
        resp = asyncio.run(p.handle_request(req))
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# F2 + F9: start, status, stop, leftovers, app exit
# ---------------------------------------------------------------------------

class TestLifecycle:

    def test_auto_start_sets_state_and_pid_file(self, sandbox):
        assert routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "anthropic")
        proc = FakeProcess.started[-1]
        assert proc.cmd[proc.cmd.index("--provider") + 1] == "anthropic"
        s = _status()
        assert s["running"] and s["provider"] == "anthropic" and s["integration"] == "langchain"
        pid_file = sandbox["tmp"] / "llm-proxy.pid"
        info = json.loads(pid_file.read_text())
        assert info["pid"] == proc.pid and info["started"] == f"start-{proc.pid}"
        assert stat.S_IMODE(pid_file.stat().st_mode) == 0o600

    def test_auto_start_multi_provider(self):
        assert routes.auto_start_from_config("langchain", "multi-provider", "127.0.0.1", PORT, None)
        proc = FakeProcess.started[-1]
        assert "--multi" in proc.cmd and "--provider" not in proc.cmd
        s = _status()
        assert s["running"] and s["multi"] and s["provider"] == "multi"

    def test_start_twice_spawns_once(self):
        assert _start(provider="openai")["status"] == "started"
        assert _start(provider="openai")["status"] == "already_running"
        assert len(FakeProcess.started) == 1

    def test_stop_then_status(self, sandbox):
        _start(provider="openai")
        proc = FakeProcess.started[-1]
        res = asyncio.run(routes.stop_proxy())
        assert res["status"] == "stopped" and proc.terminated
        assert not _status()["running"]
        assert not (sandbox["tmp"] / "llm-proxy.pid").exists()
        assert asyncio.run(routes.stop_proxy())["status"] == "not_running"

    def test_status_without_handle_port_free(self):
        s = _status()
        assert s["running"] is False and "message" not in s

    def test_foreign_process_on_port_is_reported(self):
        PORT_TAKEN["value"] = True
        HEALTHY["value"] = False
        s = _status()
        assert s["running"] is False
        assert s["message"] == f"Port {PORT} is in use by another program."
        res = _start(provider="openai")
        assert res["status"] == "error" and "in use by another program" in res["message"]
        assert routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "openai") is False
        assert FakeProcess.started == []

    def _leave_leftover(self, sandbox, cmd="python -m securevector.integrations.openclaw_llm_proxy --port 18742",
                        started="T0", **extra):
        LIVE[4242] = (started, cmd)
        PORT_TAKEN["value"] = True
        info = {"pid": 4242, "started": "T0", "port": PORT, "provider": "groq",
                "integration": "n8n", "multi": False, "openclaw": False}
        info.update(extra)
        (sandbox["tmp"] / "llm-proxy.pid").write_text(json.dumps(info))

    def test_leftover_from_previous_session_is_adopted(self, sandbox):
        self._leave_leftover(sandbox)
        s = _status()
        assert s["running"] and s["provider"] == "groq" and s["integration"] == "n8n"
        res = asyncio.run(routes.stop_proxy())
        assert res["status"] == "stopped"
        assert SIGNALS and SIGNALS[0][0] == 4242
        PORT_TAKEN["value"] = False
        assert not _status()["running"]

    def test_leftover_openclaw_patches_reverted_on_stop(self, sandbox):
        self._leave_leftover(sandbox, cmd="securevector-app --proxy --openclaw --provider openai",
                             provider="openai", integration="openclaw", openclaw=True)
        asyncio.run(routes.stop_proxy())
        assert sandbox["reverted"] == ["openai"]

    def test_auto_start_adopts_leftover_instead_of_claiming_running(self, sandbox):
        self._leave_leftover(sandbox)
        assert routes.auto_start_from_config("n8n", "single", "127.0.0.1", PORT, "groq") is True
        assert FakeProcess.started == []
        assert isinstance(routes._llm_proxy_process, routes._AdoptedProcess)

    def test_reused_pid_is_not_adopted(self, sandbox):
        self._leave_leftover(sandbox, started="T-other")
        HEALTHY["value"] = False
        s = _status()
        assert s["running"] is False
        assert "another program" in s["message"]
        assert not (sandbox["tmp"] / "llm-proxy.pid").exists()

    def test_unrelated_command_is_not_adopted(self, sandbox):
        self._leave_leftover(sandbox, cmd="/usr/bin/some-server --listen 18742")
        assert _status()["running"] is False

    def test_in_process_proxy_reports_running(self):
        routes.set_proxy_running_in_process(True, "openai")
        PORT_TAKEN["value"] = True
        s = _status()
        assert s["running"] and "message" not in s


class TestAppExit:

    def test_shutdown_stops_and_reverts(self, sandbox):
        routes.auto_start_from_config("openclaw", "multi-provider", "127.0.0.1", PORT, None)
        proc = FakeProcess.started[-1]
        from securevector.app.server import app as app_module
        asyncio.run(app_module._stop_llm_proxy_on_shutdown())
        assert proc.terminated
        assert routes._llm_proxy_process is None
        assert sandbox["reverted"]  # every provider patch reverted in multi mode

    def test_shutdown_kills_after_timeout(self, sandbox):
        routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "openai")
        proc = FakeProcess.started[-1]
        waits = []

        def slow_wait(timeout=None):
            waits.append(timeout)
            if not proc.killed:
                raise subprocess.TimeoutExpired("proxy", timeout)
            return proc.returncode

        proc.terminate = lambda: setattr(proc, "terminated", True)
        proc.wait = slow_wait
        asyncio.run(routes.shutdown_proxy())
        assert proc.terminated and proc.killed
        assert waits[0] == 5

    def test_shutdown_without_proxy_is_a_no_op(self):
        assert asyncio.run(routes.shutdown_proxy()) is None

    def test_lifespan_teardown_calls_the_proxy_stop(self):
        from securevector.app.server import app as app_module
        src = inspect.getsource(app_module.lifespan)
        after_yield = src.split("\n    yield\n", 1)[1]
        assert "_stop_llm_proxy_on_shutdown()" in after_yield

    def test_stop_works_after_app_restart(self, sandbox):
        routes.auto_start_from_config("langchain", "single", "127.0.0.1", PORT, "openai")
        proc = FakeProcess.started[-1]
        # The app restarts: in-memory handle is gone, the process and pid file remain.
        routes._llm_proxy_process = None
        assert _status()["running"]
        res = asyncio.run(routes.stop_proxy())
        assert res["status"] == "stopped"
        assert proc.pid in [pid for pid, _ in SIGNALS]


class TestLeftoverChecks:

    def _leave(self, sandbox, cmd="python -m securevector.integrations.openclaw_llm_proxy --port 18742",
               **extra):
        LIVE[4242] = ("T0", cmd)
        PORT_TAKEN["value"] = True
        info = {"pid": 4242, "started": "T0", "port": PORT, "provider": "groq",
                "integration": "n8n", "multi": False, "openclaw": False}
        info.update(extra)
        (sandbox["tmp"] / "llm-proxy.pid").write_text(json.dumps(info))

    @pytest.mark.parametrize("cmd,adopted", [
        ("python -m securevector.integrations.openclaw_llm_proxy --port 18742", True),
        ("/opt/py/bin/python3 -m securevector.integrations.openclaw_llm_proxy --multi", True),
        ("/usr/local/bin/securevector-app --proxy --openclaw --provider openai", True),
        ("/opt/py/bin/python3 /opt/py/bin/securevector-app --proxy --multi", True),
        ("/usr/bin/some-server --proxy --listen 18742", False),
        ("python -m securevector.integrations.openclaw_llm_proxy_other --port 1", False),
        ("python /tmp/securevector.integrations.openclaw_llm_proxy.py", False),
        ("/usr/local/bin/securevector-app --web", False),
    ])
    def test_command_line_matched_exactly(self, sandbox, cmd, adopted):
        self._leave(sandbox, cmd=cmd)
        assert _status()["running"] is adopted

    def test_status_runs_process_checks_off_the_event_loop(self, sandbox):
        self._leave(sandbox)
        assert _status()["running"]
        assert PS_THREADS and not any(PS_THREADS)

    def test_unhealthy_leftover_is_stopped_and_replaced(self, sandbox):
        self._leave(sandbox)
        HEALTHY["value"] = False

        def free_port_after_kill(pid, sig):
            SIGNALS.append((pid, sig))
            LIVE.pop(pid, None)
            PORT_TAKEN["value"] = False

        routes.os.kill = free_port_after_kill
        s = _status()
        assert SIGNALS and SIGNALS[0][0] == 4242
        assert len(FakeProcess.started) == 1
        new = FakeProcess.started[0]
        assert new.cmd[new.cmd.index("--provider") + 1] == "groq"
        assert s["running"] and s["provider"] == "groq"

    def test_configured_provider_differs_from_leftover(self, sandbox):
        self._leave(sandbox)

        def free_port_after_kill(pid, sig):
            SIGNALS.append((pid, sig))
            LIVE.pop(pid, None)
            PORT_TAKEN["value"] = False

        routes.os.kill = free_port_after_kill
        assert routes.auto_start_from_config("n8n", "single", "127.0.0.1", PORT, "openai")
        assert SIGNALS and SIGNALS[0][0] == 4242
        new = FakeProcess.started[-1]
        assert new.cmd[new.cmd.index("--provider") + 1] == "openai"
        assert _status()["provider"] == "openai"

    def test_same_configuration_keeps_the_leftover(self, sandbox):
        self._leave(sandbox)
        assert routes.auto_start_from_config("n8n", "single", "127.0.0.1", PORT, "groq")
        assert FakeProcess.started == [] and SIGNALS == []

    def test_unverifiable_proxy_on_port_named_in_status(self, sandbox):
        # e.g. Windows without the optional process library: no pid check
        PORT_TAKEN["value"] = True
        HEALTHY["value"] = True
        s = _status()
        assert s["running"] is False
        assert s["message"] == (f"A proxy from an earlier run is still using port {PORT}. "
                                "End it from Task Manager.")
