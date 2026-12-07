"""
LLM proxy hardening: response encodings, oversized events, Gemini streams,
what the logs hold, response headers, the CLI target URL, the usage option
fallback and error shapes. Every upstream is an in-process fake.
"""

import asyncio
import gzip
import json
import logging
import sys
from unittest.mock import AsyncMock

import pytest

pytest.importorskip("uvicorn", reason="uvicorn not installed; skipping LLM proxy tests")
pytest.importorskip("fastapi", reason="fastapi not installed; skipping LLM proxy tests")

import httpx
from starlette.requests import Request
from starlette.responses import StreamingResponse

from securevector.integrations import openclaw_llm_proxy as proxy_mod
from securevector.integrations.openclaw_llm_proxy import (
    SSE_HARD_MAX_EVENT_BYTES,
    SSE_MAX_EVENT_BYTES,
    LLMProxy,
)


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """No test may reach a real database or config, on any platform."""
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))
    monkeypatch.setattr(LLMProxy, "_get_cost_recorder", AsyncMock(return_value=None))
    monkeypatch.setattr(LLMProxy, "_INCLUDE_USAGE_REJECTED", set())
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)


def _settings(scan=False, block=False, tools=False):
    return {"scan_llm_responses": scan, "block_threats": block,
            "tool_permissions_enabled": tools, "cloud_mode_enabled": False, "cloud_api_key": None}


def _make_proxy(provider, handler, settings=None):
    p = LLMProxy(target_url=LLMProxy.PROVIDERS[provider], provider=provider, skip_url_validation=True)
    p.scanned = []

    async def scan(text, is_llm_response=False, action_taken="logged"):
        p.scanned.append(text)
        if "EVIL" in text:
            return {"is_threat": True, "threat_type": "data_leak", "risk_score": 90}
        return {"is_threat": False}

    p.scan_message = scan
    p.check_settings = AsyncMock(return_value=settings or _settings())
    p._check_budget = AsyncMock(return_value={"over_budget": False})
    p.costs = []

    async def rec(provider, agent_id, body, session_id=None):
        p.costs.append(body)

    p._record_cost = rec
    p._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return p


def _request(path, body, headers=None, query=b"", method="POST"):
    raw = json.dumps(body).encode() if body is not None else b""
    hdrs = [(b"content-type", b"application/json")]
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode(), v.encode()))
    scope = {"type": "http", "method": method, "path": path, "query_string": query, "headers": hdrs}
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    return Request(scope, receive)


async def _body(resp):
    if isinstance(resp, StreamingResponse):
        out = b""
        async for c in resp.body_iterator:
            out += c if isinstance(c, bytes) else c.encode()
        return out
    return bytes(resp.body)


async def _settle():
    for _ in range(5):
        await asyncio.sleep(0)


def _chunk(text=None, usage="absent", choices=True):
    d = {"id": "c1", "model": "gpt-4o",
         "choices": [{"index": 0, "delta": {"content": text or ""}}] if choices else []}
    if usage != "absent":
        d["usage"] = usage
    return b"data: " + json.dumps(d).encode() + b"\n\n"


CHAT = "/v1/chat/completions"
CHAT_BODY = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
STREAM_BODY = {**CHAT_BODY, "stream": True}
UNDECODABLE = "br" if "br" not in LLMProxy.UPSTREAM_ACCEPT_ENCODING else "compress"


# ---------------------------------------------------------------------------
# B: encodings
# ---------------------------------------------------------------------------

class TestEncodings:

    def test_asks_only_for_decodable_encodings(self):
        encs = [e.strip() for e in LLMProxy.UPSTREAM_ACCEPT_ENCODING.split(",")]
        assert encs[:2] == ["gzip", "deflate"]
        from httpx._decoders import SUPPORTED_DECODERS
        for e in encs:
            assert e in SUPPORTED_DECODERS

    @pytest.mark.asyncio
    async def test_client_br_upstream_gzip_is_scanned_and_readable(self):
        seen = {}
        payload = {"model": "gpt-4o", "choices": [{"message": {"content": "hello plain words"}}]}

        async def handler(request):
            seen["ae"] = request.headers.get("accept-encoding")
            return httpx.Response(200, headers={"content-type": "application/json", "content-encoding": "gzip"},
                                  content=gzip.compress(json.dumps(payload).encode()))

        p = _make_proxy("openai", handler, _settings(scan=True))
        resp = await p.handle_request(_request(CHAT, CHAT_BODY, headers={"accept-encoding": "br"}))
        assert seen["ae"] == LLMProxy.UPSTREAM_ACCEPT_ENCODING
        body = await _body(resp)
        assert json.loads(body) == payload
        assert "content-encoding" not in resp.headers
        assert any("hello plain words" in t for t in p.scanned)

    @pytest.mark.parametrize("stream", [False, True])
    @pytest.mark.asyncio
    async def test_undecodable_upstream_refused_in_block_mode(self, stream):
        async def handler(request):
            return httpx.Response(200, headers={"content-type": "application/json",
                                                "content-encoding": UNDECODABLE}, content=b"\x8b\x00opaque")

        p = _make_proxy("openai", handler, _settings(scan=True, block=True))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY if stream else CHAT_BODY))
        assert resp.status_code == 502
        err = json.loads(await _body(resp))["error"]
        assert err["message"] == "SecureVector could not read the provider's response."

    @pytest.mark.parametrize("stream", [False, True])
    @pytest.mark.asyncio
    async def test_undecodable_upstream_passed_unchanged_in_monitor_mode(self, stream):
        raw = b"\x8b\x00opaque-bytes"

        async def handler(request):
            async def gen():
                yield raw[:5]
                yield raw[5:]
            return httpx.Response(200, headers={"content-type": "text/event-stream" if stream else "application/json",
                                                "content-encoding": UNDECODABLE}, content=gen())

        p = _make_proxy("openai", handler, _settings(scan=True))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY if stream else CHAT_BODY))
        assert resp.status_code == 200
        assert await _body(resp) == raw
        assert resp.headers["content-encoding"] == UNDECODABLE
        assert p.stats["unscanned_responses"] == 1

    @pytest.mark.parametrize("scan", [True, False])
    @pytest.mark.asyncio
    async def test_streamed_gzip_is_decoded_and_scanned(self, scan):
        sse = _chunk("gzip words") + b"data: [DONE]\n\n"
        packed = gzip.compress(sse)

        async def handler(request):
            async def gen():
                yield packed[:10]
                yield packed[10:]
            return httpx.Response(200, headers={"content-type": "text/event-stream",
                                                "content-encoding": "gzip"}, content=gen())

        p = _make_proxy("groq", handler, _settings(scan=scan))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert await _body(resp) == sse
        assert "content-encoding" not in resp.headers
        if scan:
            assert any("gzip words" in t for t in p.scanned)


# ---------------------------------------------------------------------------
# C: oversized events
# ---------------------------------------------------------------------------

def _big_event(size, evil_at=None):
    filler = bytearray(b"x" * size)
    if evil_at is not None:
        filler[evil_at:evil_at + 4] = b"EVIL"
    d = b'{"choices":[{"index":0,"delta":{"content":"' + bytes(filler) + b'"}}]}'
    return b"data: " + d + b"\n\n"


def _chunked_handler(raw, piece=65536):
    async def handler(request):
        async def gen():
            for i in range(0, len(raw), piece):
                yield raw[i:i + piece]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=gen())
    return handler


class TestOversizedEvents:

    @pytest.mark.asyncio
    async def test_block_mode_scans_windows_and_sees_boundary_detection(self):
        # "EVIL" straddles the first 64 KB window edge of the event's text
        # 50 bytes of SSE and JSON precede the content, so EVIL covers bytes 65534..65537
        raw = _chunk("a") + _big_event(SSE_MAX_EVENT_BYTES + 200_000, evil_at=65536 - 52) + _chunk("b")
        p = _make_proxy("groq", _chunked_handler(raw), _settings(scan=True, block=True))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert 400 <= resp.status_code < 500
        assert "SecureVector" in json.loads(await _body(resp))["error"]["message"]
        assert all(len(t) <= proxy_mod.SCAN_WINDOW_CHARS for t in p.scanned)

    @pytest.mark.asyncio
    async def test_block_mode_clean_oversized_event_is_delivered(self):
        raw = _chunk("a") + _big_event(SSE_MAX_EVENT_BYTES + 10) + _chunk("b")
        p = _make_proxy("groq", _chunked_handler(raw), _settings(scan=True, block=True))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert resp.status_code == 200
        assert await _body(resp) == raw
        assert p.stats.get("unscanned_events", 0) == 0
        assert len(p.scanned) > 2

    @pytest.mark.asyncio
    async def test_block_mode_scan_failure_ends_with_error(self):
        raw = _big_event(SSE_MAX_EVENT_BYTES + 10)
        p = _make_proxy("groq", _chunked_handler(raw), _settings(scan=True, block=True))

        async def broken(text, is_llm_response=False, **k):
            if is_llm_response:
                raise RuntimeError("scanner down")
            return {"is_threat": False}

        p.scan_message = broken
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert resp.status_code >= 400
        assert "SecureVector" in json.loads(await _body(resp))["error"]["message"]

    @pytest.mark.parametrize("scan", [True, False], ids=["buffered-monitor", "passthrough"])
    @pytest.mark.asyncio
    async def test_monitor_mode_passes_through_and_counts(self, scan):
        raw = _chunk("a") + _big_event(SSE_MAX_EVENT_BYTES + 10, evil_at=5000) + _chunk("b")
        p = _make_proxy("groq", _chunked_handler(raw), _settings(scan=scan))
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert await _body(resp) == raw
        assert p.stats["unscanned_events"] == 1

    @pytest.mark.parametrize("settings", [_settings(scan=True, block=True), _settings(scan=True), _settings()],
                             ids=["block", "monitor", "passthrough"])
    @pytest.mark.asyncio
    async def test_event_over_hard_cap_ends_the_stream(self, settings):
        raw = _chunk("a") + _big_event(SSE_HARD_MAX_EVENT_BYTES + 10) + _chunk("tail")
        p = _make_proxy("groq", _chunked_handler(raw, piece=1 << 20), settings)
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        out = await _body(resp)
        # Passthrough may already have sent up to one network chunk past the cap.
        assert len(out) < SSE_HARD_MAX_EVENT_BYTES + (1 << 20) + 1000
        assert b"tail" not in out
        if isinstance(resp, StreamingResponse) and resp.status_code == 200:
            assert b"SecureVector" in out.splitlines()[-2] or b"SecureVector" in out[-400:]
        else:
            assert resp.status_code >= 400


# ---------------------------------------------------------------------------
# D: Gemini streams
# ---------------------------------------------------------------------------

GEMINI_STREAM = "/v1beta/models/gemini-pro:streamGenerateContent"
GEMINI_BODY = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}


def _gemini_part(text, usage=False):
    d = {"candidates": [{"content": {"parts": [{"text": text}]}}]}
    if usage:
        d["usageMetadata"] = {"promptTokenCount": 4, "candidatesTokenCount": 2}
        d["modelVersion"] = "gemini-pro"
    return d


class TestGeminiStreams:

    @pytest.mark.asyncio
    async def test_sse_form_is_scanned_and_blocked(self):
        events = [b"data: " + json.dumps(_gemini_part("leak EVIL")).encode() + b"\r\n\r\n",
                  b"data: " + json.dumps(_gemini_part("!", usage=True)).encode() + b"\r\n\r\n"]

        async def handler(request):
            assert request.url.params.get("alt") == "sse"
            async def gen():
                for e in events:
                    yield e
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=gen())

        p = _make_proxy("gemini", handler, _settings(scan=True, block=True))
        resp = await p.handle_request(_request(GEMINI_STREAM, GEMINI_BODY, query=b"alt=sse"))
        assert 400 <= resp.status_code < 500
        assert any("leak EVIL" in t for t in p.scanned)

    @pytest.mark.asyncio
    async def test_json_array_form_is_scanned_and_costed(self):
        arr = json.dumps([_gemini_part("array words"), _gemini_part(" more", usage=True)]).encode()

        async def handler(request):
            async def gen():
                for i in range(0, len(arr), 7):
                    yield arr[i:i + 7]
            return httpx.Response(200, headers={"content-type": "application/json"}, content=gen())

        p = _make_proxy("gemini", handler, _settings(scan=True))
        resp = await p.handle_request(_request(GEMINI_STREAM, GEMINI_BODY))
        assert await _body(resp) == arr
        await _settle()
        assert any("array words more" in t for t in p.scanned)
        from securevector.app.services.cost_recorder import CostRecorder
        assert CostRecorder(None).extract_usage(p.costs[0], "gemini")[1:3] == (4, 2)

    @pytest.mark.asyncio
    async def test_json_array_over_limit_window_scanned_in_block_mode(self):
        big = "y" * (proxy_mod.GEMINI_ARRAY_MAX_BYTES + 1000)
        arr = json.dumps([_gemini_part(big[:100] + "EVIL" + big)]).encode()
        p = _make_proxy("gemini", _chunked_handler(arr, piece=1 << 20), _settings(scan=True, block=True))
        resp = await p.handle_request(_request(GEMINI_STREAM, GEMINI_BODY))
        assert 400 <= resp.status_code < 500


# ---------------------------------------------------------------------------
# E: logs
# ---------------------------------------------------------------------------

class TestLogs:

    @pytest.mark.parametrize("stream", [False, True])
    @pytest.mark.asyncio
    async def test_info_logs_hold_no_prompt_words(self, stream, caplog):
        words = ["zebra", "quantum", "marmalade"]

        async def handler(request):
            if stream:
                return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                      content=_chunk("zebra reply") + b"data: [DONE]\n\n")
            return httpx.Response(200, json={"model": "gpt-4o", "choices": [{"message": {"content": "zebra reply"}}]})

        p = _make_proxy("openai", handler, _settings(scan=True))
        caplog.set_level(logging.INFO)
        body = {"model": "gpt-4o", "stream": stream,
                "messages": [{"role": "user", "content": "zebra quantum marmalade"}]}
        resp = await p.handle_request(_request(CHAT, body))
        await _body(resp)
        await _settle()
        info = [r.getMessage() for r in caplog.records if r.levelno >= logging.INFO]
        assert info, "a proxied call logs a summary at INFO"
        for msg in info:
            for w in words:
                assert w not in msg

    @pytest.mark.asyncio
    async def test_debug_log_holds_no_key(self, caplog):
        async def handler(request):
            return httpx.Response(200, json={"model": "gpt-4o", "choices": [{"message": {"content": "ok"}}]})

        p = _make_proxy("openai", handler, _settings(scan=True))
        caplog.set_level(logging.DEBUG)
        key = "sk-" + "Ab1" * 16  # a shape the app's redaction recognises
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": f"use key {key} please"}]}
        await _body(await p.handle_request(_request(CHAT, body)))
        assert all(key not in r.getMessage() for r in caplog.records)
        assert all("please" not in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# F: non-stream headers and redirects
# ---------------------------------------------------------------------------

class TestNonStreamHeaders:

    @pytest.mark.asyncio
    async def test_only_safe_headers_reach_the_client(self):
        async def handler(request):
            return httpx.Response(200, headers=[
                ("content-type", "application/json"), ("x-request-id", "r1"),
                ("set-cookie", "a=1"), ("set-cookie", "b=2"), ("location", "https://elsewhere"),
                ("access-control-allow-origin", "*"), ("x-ratelimit-remaining-tokens", "9")],
                json={"choices": [{"message": {"content": "ok"}}]})

        p = _make_proxy("openai", handler)
        resp = await p.handle_request(_request(CHAT, CHAT_BODY))
        for h in ("set-cookie", "location", "access-control-allow-origin"):
            assert h not in resp.headers
        assert resp.headers["x-request-id"] == "r1"
        assert resp.headers["x-ratelimit-remaining-tokens"] == "9"

    @pytest.mark.parametrize("stream", [False, True])
    @pytest.mark.asyncio
    async def test_upstream_redirect_becomes_502(self, stream):
        async def handler(request):
            return httpx.Response(302, headers={"location": "http://169.254.169.254/"})

        p = _make_proxy("anthropic", handler)
        body = {"model": "claude-x", "max_tokens": 5, "stream": stream, "messages": [{"role": "user", "content": "hi"}]}
        resp = await p.handle_request(_request("/v1/messages", body))
        assert resp.status_code == 502
        assert "location" not in resp.headers
        data = json.loads(await _body(resp))
        assert data["type"] == "error" and "SecureVector" in data["error"]["message"]


# ---------------------------------------------------------------------------
# H: CLI target URL
# ---------------------------------------------------------------------------

class TestCliTargetUrl:

    @pytest.mark.parametrize("url", [
        "http://127.0.0.1:8741", "http://localhost:8741/v1", "http://[::1]:8741",
        "http://169.254.169.254/latest", "http://169.254.10.1", "http://[fd00:ec2::254]/",
        "http://metadata.google.internal/", "http://metadata/",
    ])
    def test_refused(self, url):
        with pytest.raises(ValueError):
            proxy_mod.validate_cli_target_url(url, app_port=8741)

    @pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:1234/v1", "https://api.openai.com"])
    def test_allowed(self, url):
        assert proxy_mod.validate_cli_target_url(url, app_port=8741) == url

    def test_app_port_follows_the_running_app(self):
        with pytest.raises(ValueError):
            proxy_mod.validate_cli_target_url("http://127.0.0.1:9001", app_port=9001)
        assert proxy_mod.validate_cli_target_url("http://127.0.0.1:8741", app_port=9001)

    def test_cli_exits_on_refused_target(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["proxy", "--port", "18742", "--target-url", "http://127.0.0.1:8741"])
        monkeypatch.setattr(proxy_mod.uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
        with pytest.raises(SystemExit):
            proxy_mod.main()


# ---------------------------------------------------------------------------
# I: include_usage fallback and the client's view
# ---------------------------------------------------------------------------

class TestIncludeUsageFallback:

    @pytest.mark.asyncio
    async def test_rejected_option_retried_once_and_remembered(self):
        bodies = []

        async def handler(request):
            sent = json.loads(request.content)
            bodies.append(sent)
            if "stream_options" in sent:
                return httpx.Response(400, json={"error": {"message": "Unknown parameter: stream_options"}})
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  content=_chunk("ok") + b"data: [DONE]\n\n")

        p = _make_proxy("openai", handler)
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        assert resp.status_code == 200
        assert await _body(resp) == _chunk("ok") + b"data: [DONE]\n\n"
        assert bodies == [{**STREAM_BODY, "stream_options": {"include_usage": True}}, STREAM_BODY]
        resp = await p.handle_request(_request(CHAT, STREAM_BODY))
        await _body(resp)
        assert bodies[-1] == STREAM_BODY and len(bodies) == 3

    @pytest.mark.asyncio
    async def test_genuine_400_without_injection_is_returned(self):
        calls = []

        async def handler(request):
            calls.append(1)
            return httpx.Response(400, json={"error": {"message": "bad"}})

        p = _make_proxy("openai", handler)
        body = {**STREAM_BODY, "stream_options": {"include_usage": True}}
        resp = await p.handle_request(_request(CHAT, body))
        assert resp.status_code == 400 and len(calls) == 1

    @pytest.mark.asyncio
    async def test_null_usage_fields_removed_when_client_did_not_ask(self):
        usage = {"prompt_tokens": 3, "completion_tokens": 1}
        chunks = [_chunk("Hi", usage=None), _chunk(choices=False, usage=usage), b"data: [DONE]\n\n"]

        async def handler(request):
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=b"".join(chunks))

        p = _make_proxy("openai", handler)
        out = await _body(await p.handle_request(_request(CHAT, STREAM_BODY)))
        events = [json.loads(line[6:]) for line in out.decode().split("\n")
                  if line.startswith("data: ") and line != "data: [DONE]"]
        assert len(events) == 1
        assert "usage" not in events[0]
        assert events[0]["choices"][0]["delta"]["content"] == "Hi"


# ---------------------------------------------------------------------------
# J: error shapes on the remaining blocks
# ---------------------------------------------------------------------------

class TestErrorShapes:

    @pytest.mark.asyncio
    async def test_non_stream_output_block_is_anthropic_shaped(self):
        async def handler(request):
            return httpx.Response(200, json={"model": "claude-x", "content": [{"type": "text", "text": "EVIL"}]})

        p = _make_proxy("anthropic", handler, _settings(scan=True, block=True))
        p.scan_message = AsyncMock(side_effect=lambda t, is_llm_response=False, **k: (
            {"is_threat": True, "threat_type": "x", "risk_score": 90} if is_llm_response else {"is_threat": False}))
        resp = await p.handle_request(_request("/v1/messages", {"model": "claude-x", "max_tokens": 5,
                                                               "messages": [{"role": "user", "content": "hi"}]}))
        data = json.loads(await _body(resp))
        assert resp.status_code == 400 and data["type"] == "error"
        assert "SecureVector" in data["error"]["message"]

    @pytest.mark.parametrize("status", [
        {"over_budget": True, "effective_budget_usd": 1.0, "today_spend_usd": 2.0, "budget_action": "block"},
        {"over_budget": False, "over_run_limit": True, "run_limit_action": "block", "run_limit_reason": "Run cap"},
    ], ids=["budget", "run-limit"])
    @pytest.mark.asyncio
    async def test_budget_blocks_are_anthropic_shaped(self, status):
        p = _make_proxy("anthropic", lambda r: httpx.Response(200, json={}))
        p._check_budget = AsyncMock(return_value=status)
        p._audit_run_stop = AsyncMock()
        resp = await p.handle_request(_request("/v1/messages", {"model": "claude-x", "max_tokens": 5,
                                                               "messages": [{"role": "user", "content": "hi"}]}))
        data = json.loads(await _body(resp))
        assert resp.status_code == 429 and data["type"] == "error"
        assert "SecureVector" in data["error"]["message"]


class TestPromptNeverLogged:

    @pytest.mark.asyncio
    async def test_debug_log_has_no_prompt_text_or_key(self, caplog, capsys):
        key = "sk-proj-" + "Zq7" * 16
        marker = "plumtreeorchard"
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": f"{marker} my key {key}"}]}
        p = _make_proxy("openai", lambda r: httpx.Response(200, json={"choices": []}),
                        _settings(scan=False))
        with caplog.at_level(logging.DEBUG):
            await p.handle_request(_request(CHAT, body, headers={"authorization": f"Bearer {key}"}))
        logged = caplog.text + capsys.readouterr().out
        assert key not in logged and "Zq7Zq7" not in logged
        assert marker not in logged
        assert "Scanning input" in logged
