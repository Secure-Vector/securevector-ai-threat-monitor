"""
LLM proxy: streaming responses, SSE parsing, upstream status and headers,
rewritten bodies, stream cost records and stream error shapes.

Every upstream here is an in-process fake (httpx.MockTransport); nothing
leaves the process.
"""

import asyncio
import gzip
import json
import logging
from unittest.mock import AsyncMock

import pytest

pytest.importorskip("uvicorn", reason="uvicorn not installed; skipping LLM proxy tests")
pytest.importorskip("fastapi", reason="fastapi not installed; skipping LLM proxy tests")

import httpx
from starlette.requests import Request
from starlette.responses import StreamingResponse

from securevector.integrations.openclaw_llm_proxy import (
    SSE_MAX_EVENT_BYTES,
    LLMProxy,
    SSEEventParser,
)


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """No test may reach a real database or config, on any platform."""
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(tmp_path / "home"))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _settings(scan=False, block=False, tools=False):
    return {
        "scan_llm_responses": scan,
        "block_threats": block,
        "tool_permissions_enabled": tools,
        "cloud_mode_enabled": False,
        "cloud_api_key": None,
    }


class _Recorder:
    """Stands in for CostRecorder; keeps every body it is asked to record."""

    def __init__(self):
        self.bodies = []

    async def record(self, provider, agent_id, response_body, session_id=None, **kw):
        self.bodies.append((provider, response_body))


def _make_proxy(provider, handler, settings=None):
    proxy = LLMProxy(
        target_url=LLMProxy.PROVIDERS[provider],
        securevector_url="http://127.0.0.1:8741",
        provider=provider,
        skip_url_validation=True,
    )
    proxy.scan_message = AsyncMock(return_value={"is_threat": False})
    proxy.check_settings = AsyncMock(return_value=settings or _settings())
    proxy._check_budget = AsyncMock(return_value={"over_budget": False})
    proxy.recorder = _Recorder()
    proxy._get_cost_recorder = AsyncMock(return_value=proxy.recorder)
    proxy._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return proxy


def _request(path, body, headers=None, method="POST"):
    raw = json.dumps(body).encode() if body is not None else b""
    hdrs = [(b"content-type", b"application/json")]
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode(), v.encode()))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": b"",
        "headers": hdrs,
    }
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
    """Let fire-and-forget tasks (cost recording) run."""
    for _ in range(5):
        await asyncio.sleep(0)


def _stream_handler(chunks, status=200, headers=None, captured=None, content_type="text/event-stream"):
    async def handler(request):
        if captured is not None:
            captured.append(request)

        async def gen():
            for c in chunks:
                yield c

        hdrs = {"content-type": content_type}
        hdrs.update(headers or {})
        return httpx.Response(status, headers=hdrs, content=gen())

    return handler


def _openai_chunk(text=None, usage=None, choices=True):
    d = {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-4o"}
    if choices:
        d["choices"] = [{"index": 0, "delta": {"content": text or ""}}]
    else:
        d["choices"] = []
    if usage is not None:
        d["usage"] = usage
    return b"data: " + json.dumps(d).encode() + b"\n\n"


def _events(raw: bytes):
    p = SSEEventParser()
    return [e for e in p.feed(raw) + p.close() if e.data is not None]


OPENAI_PATH = "/v1/chat/completions"
ANTHROPIC_PATH = "/v1/messages"


def _openai_stream_body(**extra):
    b = {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
    b.update(extra)
    return b


def _anthropic_stream_body():
    return {"model": "claude-x", "max_tokens": 10, "stream": True,
            "messages": [{"role": "user", "content": "hi"}]}


# Buffered path (scan on) and passthrough path (scan and tool checks off)
BOTH_PATHS = pytest.mark.parametrize("scan", [True, False], ids=["buffered", "passthrough"])


# ---------------------------------------------------------------------------
# F4: SSE event parser
# ---------------------------------------------------------------------------

class TestSSEEventParser:
    STREAM = (
        b": keep-alive comment\n\n"
        + _openai_chunk("Hello ")
        + _openai_chunk("world")
        + b"data: [DONE]\n\n"
    )

    def _texts(self, events):
        out = []
        for e in events:
            j = e.json()
            if j:
                out.append(j["choices"][0]["delta"]["content"])
        return "".join(out)

    def test_split_at_every_offset_matches_unsplit(self):
        whole = _events(self.STREAM)
        expected = self._texts(whole)
        assert expected == "Hello world"
        for i in range(len(self.STREAM) + 1):
            p = SSEEventParser()
            evs = p.feed(self.STREAM[:i]) + p.feed(self.STREAM[i:]) + p.close()
            assert self._texts(evs) == expected, f"split at {i}"
            assert b"".join(e.raw for e in evs) == self.STREAM, f"lossless at {i}"

    def test_crlf_framing(self):
        raw = self.STREAM.replace(b"\n", b"\r\n")
        for i in range(len(raw) + 1):
            p = SSEEventParser()
            evs = p.feed(raw[:i]) + p.feed(raw[i:]) + p.close()
            assert self._texts(evs) == "Hello world", f"split at {i}"

    def test_multi_line_data_field(self):
        raw = b'event: message\ndata: {"a":\ndata: 1}\n\n'
        evs = _events(raw)
        assert len(evs) == 1
        assert evs[0].event == "message"
        assert evs[0].data == '{"a":\n1}'
        assert evs[0].json() == {"a": 1}

    def test_done_and_comments_carry_no_json(self):
        evs = _events(b": c\n\ndata: [DONE]\n\n")
        assert all(e.json() is None for e in evs)

    def test_invalid_event_between_valid_ones(self):
        raw = _openai_chunk("A") + b"data: {not json\n\n" + _openai_chunk("B")
        evs = _events(raw)
        assert len(evs) == 3
        assert self._texts(evs) == "AB"

    def test_oversized_event_is_passed_on_in_pieces(self):
        """Parser level only: an event over the limit is not parsed and comes
        back as raw pieces. What the proxy does with them (window scan in
        block mode, counted as unscanned otherwise) is tested in
        test_llm_proxy_hardening.py."""
        big = b"data: " + b"x" * (SSE_MAX_EVENT_BYTES + 10) + b"\n\n"
        raw = _openai_chunk("A") + big + _openai_chunk("B")
        p = SSEEventParser()
        evs = []
        for i in range(0, len(raw), 65536):
            evs += p.feed(raw[i:i + 65536])
        evs += p.close()
        assert p.oversized_events == 1
        assert not p.too_large
        assert all(e.data is None for e in evs if e.oversized)
        assert self._texts([e for e in evs if e.data is not None]) == "AB"
        assert b"".join(e.raw for e in evs) == raw
        assert p.max_buffered <= SSE_MAX_EVENT_BYTES + 65536

    def test_event_over_hard_cap_stops_the_parser(self):
        p = SSEEventParser(max_event_bytes=100, hard_max_event_bytes=1000)
        evs = p.feed(b"data: " + b"z" * 5000 + b"\n\n" + _openai_chunk("after"))
        assert p.too_large
        assert sum(len(e.raw) for e in evs) <= 1000
        after = p.feed(_openai_chunk("more"))
        closed = p.close()
        assert after == [] and closed == []

    def test_bounded_buffer_for_one_long_line(self):
        p = SSEEventParser()
        for _ in range(40):
            p.feed(b"y" * 65536)
        assert p.max_buffered <= SSE_MAX_EVENT_BYTES + 65536
        assert p.oversized_events == 1


@pytest.mark.asyncio
async def test_split_event_text_reaches_the_output_scan():
    """An SSE event split across two network chunks is still scanned."""
    event = _openai_chunk("leak-the-secret")
    mid = len(event) // 2
    proxy = _make_proxy("openai", _stream_handler([event[:mid], event[mid:], b"data: [DONE]\n\n"]),
                        settings=_settings(scan=True))
    resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
    await _body(resp)
    texts = [c.args[0] for c in proxy.scan_message.await_args_list
             if c.kwargs.get("is_llm_response")]
    assert texts and "leak-the-secret" in texts[0]


# ---------------------------------------------------------------------------
# F3: upstream status and headers on streaming requests
# ---------------------------------------------------------------------------

class TestStreamingUpstreamStatus:

    def _error_handler(self, status, body, headers=None):
        async def handler(request):
            h = {"content-type": "application/json", "connection": "keep-alive"}
            h.update(headers or {})
            return httpx.Response(status, headers=h, content=json.dumps(body).encode())
        return handler

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_401_returned_with_status_and_body(self, scan):
        err = {"error": {"message": "Invalid API key", "type": "auth_error"}}
        proxy = _make_proxy("openai", self._error_handler(401, err, {"x-request-id": "req_1"}),
                            settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert resp.status_code == 401
        assert not isinstance(resp, StreamingResponse)
        assert json.loads(await _body(resp)) == err
        assert resp.headers["x-request-id"] == "req_1"
        assert resp.headers["content-type"].startswith("application/json")
        assert "connection" not in resp.headers

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_429_keeps_retry_after_and_rate_limit_headers(self, scan):
        err = {"error": {"message": "Rate limited"}}
        proxy = _make_proxy("openai", self._error_handler(429, err, {
            "retry-after": "7", "x-ratelimit-remaining-requests": "0"}),
            settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert resp.status_code == 429
        assert resp.headers["retry-after"] == "7"
        assert resp.headers["x-ratelimit-remaining-requests"] == "0"
        assert json.loads(await _body(resp)) == err

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_500_returned(self, scan):
        proxy = _make_proxy("anthropic", self._error_handler(500, {"type": "error"}, {"request-id": "r9"}),
                            settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(ANTHROPIC_PATH, _anthropic_stream_body()))
        assert resp.status_code == 500
        assert resp.headers["request-id"] == "r9"
        assert json.loads(await _body(resp)) == {"type": "error"}

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_200_stream_keeps_safe_headers(self, scan):
        chunks = [_openai_chunk("Hi"), b"data: [DONE]\n\n"]
        proxy = _make_proxy("groq", _stream_handler(chunks, headers={
            "x-request-id": "req_2", "content-encoding": "identity", "content-length": "999",
            "connection": "keep-alive"}), settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert isinstance(resp, StreamingResponse)
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        assert resp.headers["x-request-id"] == "req_2"
        for h in ("content-encoding", "content-length", "connection"):
            assert h not in resp.headers
        assert await _body(resp) == b"".join(chunks)


# ---------------------------------------------------------------------------
# F5: rewritten non-streaming body headers
# ---------------------------------------------------------------------------

class TestRewrittenBodyHeaders:

    @pytest.mark.asyncio
    async def test_gzip_upstream_with_blocked_tool_call_is_readable(self):
        payload = {"model": "gpt-4o", "choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "1", "type": "function",
                            "function": {"name": "shell", "arguments": "{}"}}]}}]}
        compressed = gzip.compress(json.dumps(payload).encode())

        async def handler(request):
            return httpx.Response(200, headers={"content-type": "application/json",
                                                "content-encoding": "gzip"}, content=compressed)

        proxy = _make_proxy("openai", handler, settings=_settings(tools=True))
        stripped = {"model": "gpt-4o", "choices": [{"message": {"role": "assistant",
                                                                "content": "blocked"}}]}
        proxy._evaluate_tool_permissions = AsyncMock(return_value=(stripped, ["shell"], []))
        resp = await proxy.handle_request(_request(OPENAI_PATH, {"model": "gpt-4o", "messages": []}))
        body = await _body(resp)
        assert json.loads(body) == stripped
        assert "content-encoding" not in resp.headers
        assert "transfer-encoding" not in resp.headers
        assert int(resp.headers["content-length"]) == len(body)

    @pytest.mark.asyncio
    async def test_unmodified_response_passes_through(self):
        raw = b'{"model":"gpt-4o","choices":[{"message":{"content":"hello"}}]}'

        async def handler(request):
            return httpx.Response(200, headers={"content-type": "application/json",
                                                "x-request-id": "abc"}, content=raw)

        proxy = _make_proxy("openai", handler, settings=_settings(tools=True))
        resp = await proxy.handle_request(_request(OPENAI_PATH, {"model": "gpt-4o", "messages": []}))
        assert await _body(resp) == raw
        assert resp.headers["x-request-id"] == "abc"
        assert resp.headers["content-type"] == "application/json"
        assert int(resp.headers["content-length"]) == len(raw)


# ---------------------------------------------------------------------------
# F7: cost from streams
# ---------------------------------------------------------------------------

def _anthropic_events(text="Hi"):
    def ev(name, data):
        return f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()
    return [
        ev("message_start", {"type": "message_start", "message": {
            "model": "claude-x", "usage": {"input_tokens": 10, "cache_read_input_tokens": 5,
                                           "cache_creation_input_tokens": 7, "output_tokens": 1}}}),
        ev("content_block_delta", {"type": "content_block_delta", "index": 0,
                                   "delta": {"type": "text_delta", "text": text}}),
        ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                             "usage": {"output_tokens": 20}}),
        ev("message_stop", {"type": "message_stop"}),
    ]


def _usage_of(body, provider):
    from securevector.app.services.cost_recorder import CostRecorder
    return CostRecorder(None).extract_usage(body, provider)


class TestStreamCost:

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_anthropic_stream_records_cache_write_tokens(self, scan):
        proxy = _make_proxy("anthropic", _stream_handler(_anthropic_events()),
                            settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(ANTHROPIC_PATH, _anthropic_stream_body()))
        await _body(resp)
        await _settle()
        assert len(proxy.recorder.bodies) == 1
        _, body = proxy.recorder.bodies[0]
        assert _usage_of(body, "anthropic") == ("claude-x", 10, 20, 5, 7)

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_openai_stream_without_option_gets_usage_and_hides_chunk(self, scan):
        captured = []
        usage = {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14}
        chunks = [_openai_chunk("Hi"), _openai_chunk(choices=False, usage=usage), b"data: [DONE]\n\n"]
        proxy = _make_proxy("openai", _stream_handler(chunks, captured=captured),
                            settings=_settings(scan=scan))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        out = await _body(resp)
        await _settle()
        sent = json.loads(captured[0].content)
        assert sent["stream_options"] == {"include_usage": True}
        assert out == chunks[0] + chunks[2]
        assert len(proxy.recorder.bodies) == 1
        assert _usage_of(proxy.recorder.bodies[0][1], "openai")[1:3] == (11, 3)

    @BOTH_PATHS
    @pytest.mark.asyncio
    async def test_openai_stream_with_client_option_passes_chunk(self, scan):
        captured = []
        usage = {"prompt_tokens": 11, "completion_tokens": 3}
        chunks = [_openai_chunk("Hi"), _openai_chunk(choices=False, usage=usage), b"data: [DONE]\n\n"]
        proxy = _make_proxy("openai", _stream_handler(chunks, captured=captured),
                            settings=_settings(scan=scan))
        body = _openai_stream_body(stream_options={"include_usage": True})
        resp = await proxy.handle_request(_request(OPENAI_PATH, body))
        out = await _body(resp)
        assert json.loads(captured[0].content) == body
        assert out == b"".join(chunks)

    @pytest.mark.asyncio
    async def test_provider_without_support_is_untouched(self):
        captured = []
        chunks = [_openai_chunk("Hi"), b"data: [DONE]\n\n"]
        proxy = _make_proxy("groq", _stream_handler(chunks, captured=captured))
        body = _openai_stream_body()
        resp = await proxy.handle_request(_request(OPENAI_PATH, body))
        out = await _body(resp)
        assert json.loads(captured[0].content) == body
        assert out == b"".join(chunks)

    def test_include_usage_flag_only_where_known(self):
        flagged = sorted(p for p in LLMProxy.PROVIDERS if LLMProxy.supports_include_usage(p))
        assert flagged == ["openai"]


# ---------------------------------------------------------------------------
# F8: blocks and upstream failures on streamed requests
# ---------------------------------------------------------------------------

THREAT = {"is_threat": True, "threat_type": "data_leak", "risk_score": 90}


class TestStreamBlocks:

    @pytest.mark.asyncio
    async def test_openai_output_block_is_openai_error_json(self):
        proxy = _make_proxy("openai", _stream_handler([_openai_chunk("x"), b"data: [DONE]\n\n"]),
                            settings=_settings(scan=True, block=True))
        proxy.scan_message = AsyncMock(side_effect=lambda t, is_llm_response=False, **k:
                                       THREAT if is_llm_response else {"is_threat": False})
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert not isinstance(resp, StreamingResponse)
        assert 400 <= resp.status_code < 500
        assert resp.headers["content-type"].startswith("application/json")
        err = json.loads(await _body(resp))["error"]
        assert set(err) == {"message", "type", "code"}
        assert "SecureVector" in err["message"]

    @pytest.mark.asyncio
    async def test_anthropic_output_block_is_anthropic_error_json(self):
        proxy = _make_proxy("anthropic", _stream_handler(_anthropic_events()),
                            settings=_settings(scan=True, block=True))
        proxy.scan_message = AsyncMock(side_effect=lambda t, is_llm_response=False, **k:
                                       THREAT if is_llm_response else {"is_threat": False})
        resp = await proxy.handle_request(_request(ANTHROPIC_PATH, _anthropic_stream_body()))
        assert 400 <= resp.status_code < 500
        body = json.loads(await _body(resp))
        assert body["type"] == "error"
        assert set(body["error"]) == {"type", "message"}
        assert "SecureVector" in body["error"]["message"]

    @pytest.mark.asyncio
    async def test_anthropic_input_block_on_stream_is_anthropic_shape(self):
        forwarded = []
        proxy = _make_proxy("anthropic", _stream_handler(_anthropic_events(), captured=forwarded),
                            settings=_settings(block=True))
        proxy.scan_message = AsyncMock(return_value=THREAT)
        resp = await proxy.handle_request(_request(ANTHROPIC_PATH, _anthropic_stream_body()))
        assert not forwarded
        assert 400 <= resp.status_code < 500
        body = json.loads(await _body(resp))
        assert body["type"] == "error" and "SecureVector" in body["error"]["message"]

    @pytest.mark.asyncio
    async def test_tool_denial_on_stream_is_4xx_error(self):
        tool_chunk = (b'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1",'
                      b'"type":"function","function":{"name":"shell","arguments":"{}"}}]}}]}\n\n')
        proxy = _make_proxy("openai", _stream_handler([tool_chunk, b"data: [DONE]\n\n"]),
                            settings=_settings(tools=True))
        proxy._evaluate_tool_permissions = AsyncMock(return_value=({}, ["shell"], []))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert not isinstance(resp, StreamingResponse)
        assert 400 <= resp.status_code < 500
        err = json.loads(await _body(resp))["error"]
        assert "SecureVector" in err["message"] and "shell" in err["message"]

    @pytest.mark.parametrize("provider,path,body_fn", [
        ("openai", OPENAI_PATH, _openai_stream_body),
        ("anthropic", ANTHROPIC_PATH, _anthropic_stream_body),
    ])
    @pytest.mark.asyncio
    async def test_upstream_failure_mid_stream_ends_with_error_event(self, provider, path, body_fn, caplog):
        first = _openai_chunk("Hi") if provider == "openai" else _anthropic_events()[0]

        async def handler(request):
            async def gen():
                yield first
                raise httpx.ReadError("upstream-detail-should-not-be-logged")
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=gen())

        proxy = _make_proxy(provider, handler)
        caplog.set_level(logging.DEBUG)
        resp = await proxy.handle_request(_request(path, body_fn()))
        out = await _body(resp)
        assert out.startswith(first)
        last = _events(out)[-1].json()
        if provider == "openai":
            assert "SecureVector" in last["error"]["message"]
        else:
            assert last["type"] == "error" and "SecureVector" in last["error"]["message"]
        logs = " ".join(r.getMessage() for r in caplog.records)
        assert "ReadError" in logs
        assert "upstream-detail-should-not-be-logged" not in logs
        await _settle()
        assert proxy.recorder.bodies == []

    @pytest.mark.asyncio
    async def test_upstream_failure_while_buffering_is_502_error(self):
        async def handler(request):
            async def gen():
                yield _openai_chunk("Hi")
                raise httpx.ReadError("boom")
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=gen())

        proxy = _make_proxy("openai", handler, settings=_settings(scan=True))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        assert resp.status_code == 502
        assert "SecureVector" in json.loads(await _body(resp))["error"]["message"]


# ---------------------------------------------------------------------------
# Disconnect, time to first byte, keys in logs
# ---------------------------------------------------------------------------

class TestStreamLifecycle:

    @pytest.mark.asyncio
    async def test_first_chunk_reaches_client_before_upstream_finishes(self):
        release = asyncio.Event()

        async def handler(request):
            async def gen():
                yield _openai_chunk("first")
                await release.wait()
                yield _openai_chunk("second")
                yield b"data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=gen())

        proxy = _make_proxy("groq", handler)
        resp = await asyncio.wait_for(
            proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body())), 2.0)
        it = resp.body_iterator.__aiter__()
        first = await asyncio.wait_for(it.__anext__(), 2.0)
        assert b"first" in first
        assert not release.is_set()
        release.set()
        rest = b""
        async for c in it:
            rest += c
        assert b"second" in rest

    @pytest.mark.asyncio
    async def test_client_disconnect_closes_upstream_and_records_nothing(self):
        state = {"closed": False}
        hold = asyncio.Event()

        class _UpstreamStream(httpx.AsyncByteStream):
            """Like a real transport: closing the response closes the connection."""

            async def __aiter__(self):
                yield _openai_chunk("first")
                await hold.wait()
                yield _openai_chunk("never")

            async def aclose(self):
                state["closed"] = True

        async def handler(request):
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  stream=_UpstreamStream())

        proxy = _make_proxy("openai", handler)
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        it = resp.body_iterator
        await it.__anext__()
        await it.aclose()  # what Starlette does when the client goes away
        await _settle()
        assert state["closed"] is True
        assert proxy.recorder.bodies == []

    @pytest.mark.asyncio
    async def test_cost_recorded_once_per_stream(self):
        usage = {"prompt_tokens": 1, "completion_tokens": 1}
        chunks = [_openai_chunk("a"), _openai_chunk(choices=False, usage=usage), b"data: [DONE]\n\n"]
        proxy = _make_proxy("openai", _stream_handler(chunks))
        resp = await proxy.handle_request(_request(OPENAI_PATH, _openai_stream_body()))
        await _body(resp)
        await _settle()
        assert len(proxy.recorder.bodies) == 1

    @pytest.mark.parametrize("stream", [True, False])
    @pytest.mark.asyncio
    async def test_no_key_value_in_any_log_record(self, stream, caplog):
        secret = "sk-test-DO-NOT-LOG-9f8e7d"

        async def handler(request):
            if stream:
                return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                      content=_openai_chunk("hi") + b"data: [DONE]\n\n")
            return httpx.Response(200, json={"model": "gpt-4o", "choices": [{"message": {"content": "hi"}}],
                                             "usage": {"prompt_tokens": 1, "completion_tokens": 1}})

        proxy = _make_proxy("openai", handler, settings=_settings(scan=True))
        caplog.set_level(logging.DEBUG)
        body = _openai_stream_body() if stream else {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
        resp = await proxy.handle_request(_request(OPENAI_PATH, body, headers={
            "Authorization": f"Bearer {secret}", "x-api-key": secret, "api-key": secret}))
        await _body(resp)
        await _settle()
        for r in caplog.records:
            assert secret not in r.getMessage()
            assert secret not in str(r.args)
