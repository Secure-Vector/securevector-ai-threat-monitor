"""
LLM proxy presentation: the in-process traffic counter (requests, last
request time, errors), the status payload that carries it with one setup
snippet per provider, and the Block Mode setting that must not start a
process. Nothing is started and no port is opened.
"""

import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from fastapi.responses import Response
from fastapi.testclient import TestClient

from securevector.integrations import openclaw_llm_proxy as llm
from securevector.integrations.openclaw_llm_proxy import (
    PROXY_HEALTH_PATH,
    LLMProxy,
    MultiProviderProxy,
)
from securevector.app.server.routes import proxy as routes


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))
    llm.TRAFFIC.reset()
    yield
    llm.TRAFFIC.reset()


# --- counter ---------------------------------------------------------------

class TestTrafficCounter:
    def test_starts_empty(self):
        assert llm.TRAFFIC.snapshot() == {"requests": 0, "errors": 0, "last_request_at": None}

    def test_counts_requests_errors_and_time(self, monkeypatch):
        monkeypatch.setattr(llm.time, "time", lambda: 1700000000.5)
        llm.TRAFFIC.record(error=False)
        llm.TRAFFIC.record(error=True)
        snap = llm.TRAFFIC.snapshot()
        assert snap == {"requests": 2, "errors": 1, "last_request_at": 1700000000.5}


def _single_app(handler):
    p = LLMProxy(target_url=LLMProxy.PROVIDERS["openai"], provider="openai", skip_url_validation=True)
    p.handle_request = handler
    return TestClient(p.create_app())


async def _ok(request):
    return Response(content=b"{}", status_code=200, media_type="application/json")


async def _upstream_500(request):
    return Response(content=b"{}", status_code=500, media_type="application/json")


async def _raises(request):
    raise RuntimeError("upstream gone")


class TestCountedRoutes:
    def test_health_reports_traffic_and_is_not_counted(self):
        client = _single_app(_ok)
        client.get(PROXY_HEALTH_PATH)
        body = client.get(PROXY_HEALTH_PATH).json()
        assert body["service"] == llm.PROXY_HEALTH_MARKER
        assert body["traffic"] == {"requests": 0, "errors": 0, "last_request_at": None}

    def test_single_provider_request_counted(self):
        client = _single_app(_ok)
        client.post("/v1/chat/completions", json={})
        traffic = client.get(PROXY_HEALTH_PATH).json()["traffic"]
        assert traffic["requests"] == 1
        assert traffic["errors"] == 0
        assert traffic["last_request_at"] is not None

    def test_error_status_counted_as_error(self):
        client = _single_app(_upstream_500)
        client.post("/v1/chat/completions", json={})
        assert llm.TRAFFIC.snapshot()["errors"] == 1

    def test_exception_counted_as_error(self):
        client = TestClient(_single_app(_raises).app, raise_server_exceptions=False)
        client.post("/v1/chat/completions", json={})
        snap = llm.TRAFFIC.snapshot()
        assert (snap["requests"], snap["errors"]) == (1, 1)

    def test_multi_provider_unknown_provider_is_an_error(self):
        client = TestClient(MultiProviderProxy().create_app())
        client.post("/nope/v1/chat/completions", json={})
        body = client.get(PROXY_HEALTH_PATH).json()
        assert body["traffic"]["requests"] == 1
        assert body["traffic"]["errors"] == 1

    def test_multi_provider_request_counted(self, monkeypatch):
        mp = MultiProviderProxy()
        proxy = mp.get_proxy("anthropic")
        proxy.handle_request = _ok
        client = TestClient(mp.create_app())
        client.post("/anthropic/v1/messages", json={})
        assert llm.TRAFFIC.snapshot()["requests"] == 1


# --- setup snippets ----------------------------------------------------------

class TestProviderSetup:
    def test_one_entry_per_provider(self):
        setup = llm.provider_setup("http://127.0.0.1:8742")
        assert [s["provider"] for s in setup] == list(LLMProxy.PROVIDERS)

    def test_snippet_shape(self):
        by = {s["provider"]: s for s in llm.provider_setup("http://127.0.0.1:9000")}
        assert by["openai"]["base_url"] == "http://127.0.0.1:9000/openai/v1"
        assert by["openai"]["snippet"] == "export OPENAI_BASE_URL=http://127.0.0.1:9000/openai/v1"
        assert by["anthropic"]["snippet"] == "export ANTHROPIC_BASE_URL=http://127.0.0.1:9000/anthropic"
        assert by["ollama"]["base_url"] == "http://127.0.0.1:9000/ollama/v1"
        for s in by.values():
            assert s["base_url"] in s["snippet"]
            assert s["env"] and s["label"]


# --- status payload ----------------------------------------------------------

class _Live:
    pid = 4242

    def poll(self):
        return None


@pytest.fixture
def status_env(monkeypatch):
    monkeypatch.setenv("SV_PROXY_PORT", "18743")
    monkeypatch.setattr(routes, "_adopt_leftover", lambda: False)
    monkeypatch.setattr(routes, "_is_port_in_use", lambda port: False)
    saved = (routes._llm_proxy_process, routes._proxy_running_in_process)
    routes._llm_proxy_process = None
    routes._proxy_running_in_process = False
    yield
    routes._llm_proxy_process, routes._proxy_running_in_process = saved


def _status():
    return asyncio.run(routes.get_proxy_status())


class TestStatusPayload:
    def test_stopped_has_no_traffic_and_lists_setup(self, status_env, monkeypatch):
        monkeypatch.setattr(routes, "_proxy_traffic", lambda port: pytest.fail("not running"))
        st = _status()
        assert st["running"] is False
        assert st["traffic"] is None
        assert [s["provider"] for s in st["setup"]] == list(LLMProxy.PROVIDERS)
        assert st["setup"][0]["base_url"].startswith("http://127.0.0.1:18743/")
        assert st["provider_count"] == len(LLMProxy.PROVIDERS)

    def test_running_subprocess_reads_traffic_from_health(self, status_env, monkeypatch):
        routes._llm_proxy_process = _Live()
        seen = {}

        def fake(port):
            seen["port"] = port
            return {"requests": 3, "errors": 1, "last_request_at": 1.0}

        monkeypatch.setattr(routes, "_proxy_traffic", fake)
        st = _status()
        assert st["running"] is True
        assert st["traffic"] == {"requests": 3, "errors": 1, "last_request_at": 1.0}
        assert seen["port"] == 18743

    def test_in_process_reads_the_shared_counter(self, status_env):
        routes._proxy_running_in_process = True
        llm.TRAFFIC.record(error=False)
        assert routes._proxy_traffic(18743) == llm.TRAFFIC.snapshot()
        assert _status()["traffic"]["requests"] == 1

    def test_unreachable_health_gives_none(self, monkeypatch):
        import httpx

        def boom(*a, **k):
            raise httpx.ConnectError("refused")

        monkeypatch.setattr(httpx, "get", boom)
        assert routes._proxy_traffic(1) is None


# --- Block Mode does not start a process (F12) -------------------------------

def _settings(block):
    return SimpleNamespace(
        scan_llm_responses=True, store_text_content=True, retention_days=30,
        block_threats=block, tool_permissions_enabled=True,
        action_protection_enabled=False, guardian_ml_enabled=False,
        local_only_analysis=False, residency_locked=False,
    )


@pytest.mark.parametrize("enable", [True, False])
def test_block_mode_toggle_leaves_proxy_alone(monkeypatch, enable):
    from securevector.app.server.routes import cloud_settings
    from securevector.app.services import decisions
    import securevector.app.utils.config_file as config_file
    import securevector.app.database.repositories.costs as costs
    import securevector.app.main as app_main

    state = {"settings": _settings(not enable)}

    class Repo:
        def __init__(self, db):
            pass

        async def get(self):
            return state["settings"]

        async def update(self, **kw):
            state["settings"] = _settings(kw.get("block_threats", state["settings"].block_threats))

    class Costs:
        def __init__(self, db):
            pass

        async def get_global_budget(self):
            return {}

    async def allow(*a, **k):
        return None

    calls = []
    monkeypatch.setattr(decisions, "require_person", allow)
    monkeypatch.setattr(cloud_settings, "get_database", lambda: object())
    monkeypatch.setattr(cloud_settings, "SettingsRepository", Repo)
    monkeypatch.setattr(costs, "CostsRepository", Costs)
    monkeypatch.setattr(config_file, "save_config", lambda **kw: "svconfig.yml")
    monkeypatch.setattr(config_file, "load_config", lambda: {"proxy": {"integration": "openclaw"}})
    monkeypatch.setattr(routes, "auto_start_from_config", lambda **kw: calls.append("start") or True)
    monkeypatch.setattr(routes, "_spawn_proxy", lambda cmd: calls.append("spawn"))

    async def stop():
        calls.append("stop")
        return {"status": "stopped"}

    monkeypatch.setattr(routes, "stop_proxy", stop)
    monkeypatch.setattr(app_main, "_auto_setup_proxy_multi", lambda: calls.append("patch"))
    monkeypatch.setattr(app_main, "_auto_setup_proxy_if_needed", lambda i: calls.append("patch"))
    monkeypatch.setattr(app_main, "revert_proxy", lambda: calls.append("revert"))
    saved = routes._llm_proxy_process
    routes._llm_proxy_process = _Live() if not enable else None
    try:
        req = cloud_settings.GeneralSettingsUpdate(block_threats=enable)
        resp = asyncio.run(cloud_settings.update_general_settings(req, http_request=None))
    finally:
        routes._llm_proxy_process = saved
    assert resp.block_threats is enable
    assert calls == []
    assert resp.proxy_action is None
