"""
LLM proxy provider table: Ollama as a provider, and every advertised
provider list comes from the one table.
"""

import argparse
import asyncio
import json
import sys

import pytest

pytest.importorskip("uvicorn", reason="uvicorn not installed; skipping LLM proxy tests")
pytest.importorskip("fastapi", reason="fastapi not installed; skipping LLM proxy tests")

import httpx
from unittest.mock import AsyncMock

from securevector.integrations import openclaw_llm_proxy as proxy_mod
from securevector.integrations.openclaw_llm_proxy import LLMProxy, MultiProviderProxy

@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """No test may reach a real database or config, on any platform."""
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))


TABLE = list(LLMProxy.PROVIDERS.keys())


class TestOllamaProvider:

    def test_ollama_in_table(self):
        assert LLMProxy.PROVIDERS["ollama"] == "http://localhost:11434"
        assert LLMProxy.API_PREFIXES["ollama"] == "/v1"

    def test_loopback_target_accepted_for_ollama(self):
        p = LLMProxy(target_url=LLMProxy.PROVIDERS["ollama"], provider="ollama")
        assert p.target_url == "http://localhost:11434"

    def test_cli_accepts_ollama(self):
        args = proxy_mod.build_arg_parser().parse_args(["--provider", "ollama"])
        assert args.provider == "ollama"

    @pytest.mark.asyncio
    async def test_multi_mode_routes_ollama_without_key(self):
        seen = []

        async def handler(request):
            seen.append(request)
            return httpx.Response(200, json={"model": "llama3", "choices": [{"message": {"content": "hi"}}],
                                             "usage": {"prompt_tokens": 5, "completion_tokens": 3}})

        multi = MultiProviderProxy(securevector_url="http://127.0.0.1:8741")
        p = multi.get_proxy("ollama")
        p._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        p.scan_message = AsyncMock(return_value={"is_threat": False})
        p.check_settings = AsyncMock(return_value={"scan_llm_responses": False, "block_threats": False})
        p._check_budget = AsyncMock(return_value={"over_budget": False})
        p._record_cost = AsyncMock()

        transport = httpx.ASGITransport(app=multi.create_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
            r = await c.post("/ollama/v1/chat/completions",
                             json={"model": "llama3", "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200
        assert str(seen[0].url) == "http://localhost:11434/v1/chat/completions"
        assert "authorization" not in seen[0].headers

    def test_usage_in_openai_shape_is_read_for_ollama(self):
        from securevector.app.services.cost_recorder import CostRecorder
        body = json.dumps({"model": "llama3", "usage": {"prompt_tokens": 5, "completion_tokens": 3}}).encode()
        assert CostRecorder(None).extract_usage(body, "ollama") == ("llama3", 5, 3, 0, 0)
        native = json.dumps({"model": "llama3", "prompt_eval_count": 4, "eval_count": 2}).encode()
        assert CostRecorder(None).extract_usage(native, "ollama") == ("llama3", 4, 2, 0, 0)

    @pytest.mark.asyncio
    async def test_ollama_tokens_recorded_at_no_cost(self):
        from securevector.app.services.cost_recorder import CostRecorder

        rows = []

        class _Repo:
            async def list_pricing(self):
                return []

            async def record_cost(self, **kw):
                rows.append(kw)

        rec = CostRecorder(None)
        rec._repo = _Repo()
        body = json.dumps({"model": "llama3", "usage": {"prompt_tokens": 5, "completion_tokens": 3}}).encode()
        await rec.record(provider="ollama", agent_id="a", response_body=body)
        assert len(rows) == 1
        row = rows[0]
        assert row["output_tokens"] == 3
        assert row["total_cost_usd"] == 0
        # Local models stay unpriced (see test_cost_cache_pricing): no invented rate.
        assert row["pricing_known"] is False


class TestOneProviderSource:

    def test_route_allowlist_is_the_table(self):
        from securevector.app.server.routes import proxy as routes
        assert list(routes.PROVIDERS) == TABLE

    def test_status_lists_the_table(self, monkeypatch):
        from securevector.app.server.routes import proxy as routes
        monkeypatch.setattr(routes, "_is_port_in_use", lambda port: False)
        monkeypatch.setattr(routes, "_read_pid_file", lambda: None, raising=False)
        status = asyncio.run(routes.get_proxy_status())
        assert status["providers"] == TABLE

    def test_proxy_cli_choices_are_the_table(self):
        parser = proxy_mod.build_arg_parser()
        action = next(a for a in parser._actions if a.dest == "provider")
        assert list(action.choices) == TABLE

    @pytest.mark.asyncio
    async def test_multi_root_page_lists_the_table(self):
        multi = MultiProviderProxy(securevector_url="http://127.0.0.1:8741")
        transport = httpx.ASGITransport(app=multi.create_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
            page = (await c.get("/")).json()
        assert page["providers"] == TABLE
        for name in page["usage"]:
            assert name in TABLE

    def test_app_cli_choices_are_the_table(self, monkeypatch):
        from securevector.app import main as app_main

        captured = {}

        class _Stop(Exception):
            pass

        def fake_parse(self, *a, **k):
            captured["parser"] = self
            raise _Stop

        monkeypatch.setattr(sys, "argv", ["securevector-app"])
        monkeypatch.setattr(argparse.ArgumentParser, "parse_args", fake_parse)
        with pytest.raises(_Stop):
            app_main.main()
        action = next(a for a in captured["parser"]._actions if a.dest == "provider")
        assert list(action.choices) == TABLE

    def test_config_error_lists_the_table(self, monkeypatch):
        from securevector.app.server.routes import proxy as routes
        monkeypatch.setattr(routes, "_is_port_in_use", lambda port: False)
        with pytest.raises(ValueError) as exc:
            routes.auto_start_from_config("langchain", "single", "127.0.0.1", 18742, provider=None)
        for name in TABLE:
            assert name in str(exc.value)
        assert "grok" not in str(exc.value)
