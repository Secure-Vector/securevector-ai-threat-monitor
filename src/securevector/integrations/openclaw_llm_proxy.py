#!/usr/bin/env python3
"""
SecureVector OpenClaw LLM Proxy

Sits between OpenClaw (or any LLM client) and the LLM provider (OpenAI, Anthropic, etc.).
Scans all messages before they reach the LLM and scans responses for data leakage.

This captures ALL traffic regardless of client (TUI, Telegram, API, etc.).

Usage:
    python -m securevector.integrations.openclaw_llm_proxy --provider openai --port 8742

    Then configure OpenClaw to use http://localhost:8742 as the API base URL:
    OPENAI_BASE_URL=http://localhost:8742 openclaw gateway
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from logging.handlers import RotatingFileHandler
from typing import Optional
from urllib.parse import urlparse

try:
    import httpx
    from fastapi import FastAPI, Request, Response
    from fastapi.responses import StreamingResponse
    import uvicorn
except ImportError as _e:
    _missing = str(_e)
    if __name__ == "__main__":
        print("Missing dependencies. Install with:")
        print("  pip install httpx fastapi uvicorn")
        sys.exit(1)
    else:
        raise ImportError(
            f"openclaw_llm_proxy requires optional dependencies ({_missing}). "
            "Install with: pip install httpx fastapi uvicorn"
        ) from _e

logger = logging.getLogger(__name__)

# Completely disable httpx logging to prevent API keys from appearing in logs
logging.getLogger("httpx").setLevel(logging.CRITICAL)
logging.getLogger("httpx").propagate = False

# Health path answered by every proxy app, with a fixed marker, so the app
# can tell a live SecureVector proxy from another program on the port.
PROXY_HEALTH_PATH = "/__securevector/health"
PROXY_HEALTH_MARKER = "securevector-llm-proxy"

class ProxyTraffic:
    """Process-wide request counter for the proxy: requests, errors (a
    status of 400 or above, or an exception) and the last request time.
    Reported on the health path; the app reads it for the traffic card."""

    def __init__(self):
        self.reset()

    def reset(self) -> None:
        self.requests = 0
        self.errors = 0
        self.last_request_at: Optional[float] = None

    def record(self, error: bool) -> None:
        self.requests += 1
        if error:
            self.errors += 1
        self.last_request_at = time.time()

    def snapshot(self) -> dict:
        return {
            "requests": self.requests,
            "errors": self.errors,
            "last_request_at": self.last_request_at,
        }


TRAFFIC = ProxyTraffic()


async def _counted(handler, request):
    """Run one proxied request and count it."""
    try:
        response = await handler(request)
    except Exception:
        TRAFFIC.record(error=True)
        raise
    TRAFFIC.record(error=getattr(response, "status_code", 200) >= 400)
    return response


# How a client points at each provider through the proxy: the base URL
# variable and the path after the provider name. Default: OpenAI-compatible.
_SETUP_ENV = {
    "anthropic": ("ANTHROPIC_BASE_URL", ""),
    "gemini": ("GOOGLE_GEMINI_BASE_URL", ""),
}
_SETUP_LABELS = {
    "openai": "OpenAI", "anthropic": "Anthropic", "groq": "Groq",
    "cerebras": "Cerebras", "mistral": "Mistral", "xai": "xAI",
    "gemini": "Google Gemini", "moonshot": "Moonshot", "minimax": "MiniMax",
    "deepseek": "DeepSeek", "together": "Together AI", "cohere": "Cohere",
    "ollama": "Ollama",
}


def provider_setup(base: str) -> list:
    """One setup snippet per provider in LLMProxy.PROVIDERS, for a proxy
    reachable at ``base`` (multi-provider routing, ``/<provider>/...``)."""
    base = base.rstrip("/")
    out = []
    for name in LLMProxy.PROVIDERS:
        env, suffix = _SETUP_ENV.get(name, ("OPENAI_BASE_URL", "/v1"))
        url = f"{base}/{name}{suffix}"
        out.append({
            "provider": name,
            "label": _SETUP_LABELS.get(name, name),
            "env": env,
            "base_url": url,
            "snippet": f"export {env}={url}",
        })
    return out


# Set by the app when it starts the proxy: the log file the proxy writes.
PROXY_LOG_ENV = "SV_PROXY_LOG_FILE"
PROXY_LOG_MAX_BYTES = 5 * 1024 * 1024


class _OwnerOnlyRotatingFileHandler(RotatingFileHandler):
    """Rotating log (5 MB, one backup) whose files are created readable by
    the owner only. A failure to write is dropped: logging must never fail
    a request."""

    _sv_proxy_log = True

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(self.baseFilename, 0o600)
        except OSError:
            pass
        return os.fdopen(fd, "a", encoding=self.encoding)

    def handle(self, record):
        try:
            return super().handle(record)
        except Exception:
            return False

    def handleError(self, record):
        pass


def configure_child_logging(path: str) -> logging.Handler:
    """In the proxy process: write logs to ``path`` (created by this process,
    owner-only, 5 MB with one backup). Idempotent per path."""
    root = logging.getLogger()
    target = os.path.abspath(path)
    for h in root.handlers:
        if getattr(h, "_sv_proxy_log", False) and getattr(h, "baseFilename", None) == target:
            return h
    handler = _OwnerOnlyRotatingFileHandler(
        target, maxBytes=PROXY_LOG_MAX_BYTES, backupCount=1, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)
    logging.raiseExceptions = False
    return handler


if os.environ.get(PROXY_LOG_ENV):
    try:
        configure_child_logging(os.environ[PROXY_LOG_ENV])
    except Exception:
        pass


# Security: Allowed hosts for target URLs (prevents SSRF to internal services)
ALLOWED_TARGET_HOSTS = {
    # Known LLM providers
    "api.openai.com",
    "api.anthropic.com",
    "api.groq.com",
    "api.cerebras.ai",
    "api.mistral.ai",
    "api.x.ai",
    "generativelanguage.googleapis.com",
    "api.moonshot.ai",
    "api.minimax.chat",
    "api.deepseek.com",
    "api.together.xyz",
    "api.cohere.ai",
    # Local development
    "localhost",
    "127.0.0.1",
}

# Security: Allowed hosts for SecureVector URL
ALLOWED_SECUREVECTOR_HOSTS = {
    "localhost",
    "127.0.0.1",
    "scan.securevector.io",  # Cloud API
}


def validate_url(url: str, allowed_hosts: set, url_type: str) -> str:
    """Validate URL against allowed hosts to prevent SSRF.

    Args:
        url: The URL to validate
        allowed_hosts: Set of allowed hostnames
        url_type: Description for error messages (e.g., "target URL")

    Returns:
        The validated URL

    Raises:
        ValueError: If URL is invalid or host not allowed
    """
    try:
        parsed = urlparse(url)
    except Exception as e:
        raise ValueError(f"Invalid {url_type}: {e}")

    if not parsed.scheme:
        raise ValueError(f"Invalid {url_type}: missing scheme (http/https)")

    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid {url_type}: scheme must be http or https")

    if not parsed.hostname:
        raise ValueError(f"Invalid {url_type}: missing hostname")

    hostname = parsed.hostname.lower()

    if hostname in allowed_hosts:
        return url

    # Check if it's a private IP (SSRF protection)
    import ipaddress
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private:
            raise ValueError(
                f"Invalid {url_type}: private IP addresses not allowed ({hostname}). "
                f"Use localhost or 127.0.0.1 for local services."
            )
    except ValueError:
        # Not an IP address, it's a hostname - check against allowlist
        if hostname not in allowed_hosts:
            raise ValueError(
                f"Invalid {url_type}: host '{hostname}' not in allowed list. "
                f"Allowed: {', '.join(sorted(allowed_hosts))}"
            )

    return url


# Cloud metadata endpoints by name; their addresses are refused as link-local.
_METADATA_HOSTS = {
    "metadata", "metadata.google.internal", "metadata.goog",
    "instance-data", "instance-data.ec2.internal", "metadata.azure.com",
}


def validate_cli_target_url(url: str, app_port: int) -> str:
    """Extra checks for a --target-url given on the command line: never the
    app's own port on loopback, never link-local or cloud metadata
    addresses. Other loopback ports and public hosts stay allowed."""
    import ipaddress

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("Invalid target URL: use http or https with a host name")
    if host in _METADATA_HOSTS:
        raise ValueError(f"Invalid target URL: {host} is a cloud metadata address")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip == ipaddress.ip_address("fd00:ec2::254")):
        raise ValueError(f"Invalid target URL: {host} is a link-local or metadata address")
    is_loopback = host == "localhost" or (ip is not None and ip.is_loopback)
    if is_loopback:
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            raise ValueError("Invalid target URL: bad port")
        if port == app_port:
            raise ValueError("Invalid target URL: that is the SecureVector app itself")
    return url


# ---------------------------------------------------------------------------
# Server-sent events
# ---------------------------------------------------------------------------

# A single event larger than this is no longer parsed: it passes in pieces,
# scanned in overlapping windows in block mode, counted as unscanned otherwise.
SSE_MAX_EVENT_BYTES = 1024 * 1024
# A single event larger than this ends the stream in every mode.
SSE_HARD_MAX_EVENT_BYTES = 16 * 1024 * 1024
# Window scanning of text that is too large to parse: 64 KB windows with a
# 4 KB overlap, so a detection spanning a window edge is still seen.
SCAN_WINDOW_CHARS = 64 * 1024
SCAN_WINDOW_OVERLAP = 4 * 1024
# Gemini's JSON-array stream is buffered up to this size, then parsed.
GEMINI_ARRAY_MAX_BYTES = 8 * 1024 * 1024


def _decodable_encodings() -> str:
    """Content encodings the installed HTTP library can decode: gzip and
    deflate always, br and zstd only when their optional packages import."""
    encodings = ["gzip", "deflate"]
    try:
        from httpx._decoders import SUPPORTED_DECODERS
        supported = set(SUPPORTED_DECODERS)
    except Exception:
        supported = set()
    for optional in ("br", "zstd"):
        if optional in supported:
            encodings.append(optional)
    return ", ".join(encodings)

_EOL_RE = re.compile(rb"[\r\n]")


class SSEEvent:
    """One server-sent event, or a raw piece the parser passed through.

    ``raw`` holds the exact bytes the event was read from, so joining the
    ``raw`` of every item a parser returns gives back its input unchanged.
    ``data`` is None for comments, stray blank lines and oversized pieces.
    """

    __slots__ = ("event", "data", "raw", "oversized")

    def __init__(self, raw: bytes, data: Optional[str] = None,
                 event: Optional[str] = None, oversized: bool = False):
        self.raw = raw
        self.data = data
        self.event = event
        self.oversized = oversized

    def json(self) -> Optional[dict]:
        """The data field parsed as JSON, or None ([DONE], comments, invalid)."""
        if self.data is None or self.data.strip() == "[DONE]":
            return None
        try:
            value = json.loads(self.data)
        except (ValueError, TypeError):
            return None
        return value if isinstance(value, dict) else None


class SSEEventParser:
    """Incremental text/event-stream parser.

    Feed it network chunks in order; it returns the events completed so far.
    Handles LF, CRLF and CR line endings, multi-line ``data:`` fields,
    comments and ``[DONE]``. Holds at most one event in memory: an event
    larger than ``max_event_bytes`` is passed through in pieces, unparsed,
    and counted in ``oversized_events``.
    """

    def __init__(self, max_event_bytes: int = SSE_MAX_EVENT_BYTES,
                 hard_max_event_bytes: int = SSE_HARD_MAX_EVENT_BYTES):
        self.max_event_bytes = max_event_bytes
        self.hard_max_event_bytes = hard_max_event_bytes
        self.oversized_events = 0
        # Set once one event passes hard_max_event_bytes; nothing more is
        # returned after that and the caller ends the stream.
        self.too_large = False
        self._skip_total = 0
        self.max_buffered = 0
        self._buf = bytearray()          # bytes not yet split into a line
        self._event_raw = bytearray()    # raw bytes of the event's complete lines
        self._lines: list[bytes] = []
        self._skipping = False           # inside an oversized event
        self._at_line_start = True       # skipping: last byte passed was an EOL

    def feed(self, chunk: bytes) -> list:
        if self.too_large:
            return []
        if chunk:
            self._buf.extend(chunk)
        self.max_buffered = max(self.max_buffered, len(self._buf) + len(self._event_raw))
        return self._drain(final=False)

    def close(self) -> list:
        """Flush whatever is left at the end of the stream."""
        if self.too_large:
            return []
        items = self._drain(final=True)
        if self.too_large:
            return items
        if self._skipping:
            if self._buf:
                self._emit_oversized(items, bytes(self._buf))
            self._buf.clear()
            self._skipping = False
            return items
        if self._buf:
            self._event_raw.extend(self._buf)
            self._lines.append(bytes(self._buf))
            self._buf.clear()
        if self._event_raw:
            items.append(self._dispatch())
        return items

    def _start_skip(self, items: list, take_partial_line: bool) -> None:
        self.oversized_events += 1
        self._skip_total = 0
        logger.info("[llm-proxy] SSE event over %d bytes is passed on without being parsed",
                    self.max_event_bytes)
        piece = bytes(self._event_raw)
        self._at_line_start = True
        if take_partial_line and self._buf:
            piece += bytes(self._buf)
            self._buf.clear()
            self._at_line_start = False
        self._event_raw.clear()
        self._lines.clear()
        self._skipping = True
        if piece:
            self._emit_oversized(items, piece)

    def _emit_oversized(self, items: list, piece: bytes) -> None:
        self._skip_total += len(piece)
        if self._skip_total > self.hard_max_event_bytes:
            if not self.too_large:
                logger.warning("[llm-proxy] SSE event over %d bytes: stream ended",
                               self.hard_max_event_bytes)
            self.too_large = True
            self._buf.clear()
            return
        items.append(SSEEvent(piece, oversized=True))

    def _drain(self, final: bool) -> list:
        items: list = []
        while not self.too_large:
            m = _EOL_RE.search(self._buf)
            if m is None or (not final and m.start() == len(self._buf) - 1
                             and self._buf[-1:] == b"\r"):
                # No complete line yet (a trailing CR may be half of CRLF).
                if self._skipping:
                    keep = 1 if self._buf[-1:] == b"\r" and not final else 0
                    out = bytes(self._buf[:len(self._buf) - keep])
                    if out:
                        del self._buf[:len(out)]
                        self._emit_oversized(items, out)
                        self._at_line_start = False
                elif len(self._event_raw) + len(self._buf) > self.max_event_bytes:
                    self._start_skip(items, take_partial_line=True)
                    continue
                break
            i = m.start()
            term = 2 if self._buf[i:i + 2] == b"\r\n" else 1
            line = bytes(self._buf[:i])
            raw = bytes(self._buf[:i + term])
            del self._buf[:i + term]
            if self._skipping:
                self._emit_oversized(items, raw)
                if not line and self._at_line_start:
                    self._skipping = False
                self._at_line_start = True
                continue
            self._event_raw.extend(raw)
            if not line:
                items.append(self._dispatch())
            else:
                self._lines.append(line)
                if len(self._event_raw) > self.max_event_bytes:
                    self._start_skip(items, take_partial_line=False)
        return items

    def _dispatch(self) -> SSEEvent:
        raw = bytes(self._event_raw)
        data_lines: list[str] = []
        event_name = None
        for line in self._lines:
            text = line.decode("utf-8", errors="replace")
            if text.startswith(":"):
                continue
            field, sep, value = text.partition(":")
            if sep and value.startswith(" "):
                value = value[1:]
            if field == "data":
                data_lines.append(value)
            elif field == "event":
                event_name = value
        self._event_raw.clear()
        self._lines.clear()
        data = "\n".join(data_lines) if data_lines else None
        return SSEEvent(raw, data=data, event=event_name)


# ---------------------------------------------------------------------------
# Response headers
# ---------------------------------------------------------------------------

_HOP_BY_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}

_SAFE_HEADER_NAMES = {
    "content-type", "retry-after", "retry-after-ms", "x-request-id", "request-id",
    "openai-processing-ms", "openai-version",
}


def _safe_response_headers(headers) -> dict:
    """Upstream headers a client may need: content type, retry and rate-limit
    hints, provider request ids. Never hop-by-hop, encoding or length."""
    out = {}
    for name, value in headers.items():
        lname = name.lower()
        if (lname in _SAFE_HEADER_NAMES
                or lname.startswith("x-ratelimit-")
                or lname.startswith("anthropic-ratelimit-")
                or lname.endswith("-request-id")):
            out[lname] = value
    return out


def _stream_headers(headers) -> dict:
    out = _safe_response_headers(headers)
    out.setdefault("content-type", "text/event-stream")
    return out


def _rewritten_response(content: bytes, status_code: int, upstream_headers) -> Response:
    """Every response whose body the proxy re-frames goes through here: the
    body is already decoded, so content-encoding, content-length and
    transfer-encoding are dropped and a correct length is set."""
    headers = {}
    for name, value in upstream_headers.items():
        lname = name.lower()
        if lname in _HOP_BY_HOP_HEADERS or lname in ("content-encoding", "content-length"):
            continue
        headers[lname] = value
    headers["content-length"] = str(len(content))
    return Response(content=content, status_code=status_code, headers=headers)


def _is_usage_only_chunk(data: dict) -> bool:
    """The final chat-completions chunk sent for stream_options.include_usage."""
    return data.get("choices") == [] and bool(data.get("usage"))


class _StreamUsage:
    """Collects token usage from parsed stream events.

    Anthropic splits usage across message_start (input, cache read, cache
    write) and message_delta (output, and sometimes updated counts). Other
    providers send it in one late event, the last one carrying usage wins.
    """

    _ANTHROPIC_KEYS = ("input_tokens", "output_tokens",
                       "cache_read_input_tokens", "cache_creation_input_tokens")
    _USAGE_MARKERS = ("prompt_tokens", "input_tokens", "output_tokens", "usageMetadata",
                      "prompt_eval_count", "response.completed")

    def __init__(self, provider: str):
        self.provider = provider
        self._model = ""
        self._anthropic: dict = {}
        self._last: Optional[str] = None

    def add(self, data: dict, raw_data: Optional[str]) -> None:
        if self.provider == "anthropic":
            t = data.get("type", "")
            usage = None
            if t == "message_start":
                msg = data.get("message") or {}
                self._model = msg.get("model", self._model) or self._model
                usage = msg.get("usage")
            elif t == "message_delta":
                usage = data.get("usage")
            if isinstance(usage, dict):
                for key in self._ANTHROPIC_KEYS:
                    if usage.get(key) is not None:
                        self._anthropic[key] = usage[key]
            return
        if raw_data and any(k in raw_data for k in self._USAGE_MARKERS):
            self._last = raw_data

    def body(self) -> Optional[bytes]:
        if self.provider == "anthropic":
            if not any(self._anthropic.get(k) for k in ("input_tokens", "output_tokens")):
                return None
            return json.dumps({
                "model": self._model,
                "usage": {k: int(self._anthropic.get(k) or 0) for k in self._ANTHROPIC_KEYS},
            }).encode()
        return self._last.encode("utf-8") if self._last else None


_DECODABLE_ENCODINGS = {e.strip() for e in _decodable_encodings().split(",")}


def _undecodable_encoding(headers) -> bool:
    """True when the response uses a content encoding this proxy cannot decode."""
    value = headers.get("content-encoding", "") or ""
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    return any(t not in _DECODABLE_ENCODINGS and t != "identity" for t in tokens)


def _model_name(body: object) -> str:
    if isinstance(body, dict):
        return str(body.get("model") or "")[:80]
    return ""


def _redacted_preview(text: str, limit: int = 200) -> str:
    """Debug-only preview with secrets removed by the app's redaction."""
    try:
        from securevector.app.utils.redaction import redact_secrets
        redacted, _count = redact_secrets(text)
    except Exception:
        return "[preview unavailable]"
    return redacted[:limit].replace("\n", " ")


class _WindowScanner:
    """Scans text too large to parse in overlapping windows as it passes:
    SCAN_WINDOW_CHARS windows overlapping by SCAN_WINDOW_OVERLAP, so a match
    across a window edge is still seen. Records the first threat, or that a
    scan could not be done."""

    def __init__(self, scan):
        self._scan_fn = scan
        self._buf = ""
        self._pending = False
        self.threat: Optional[dict] = None
        self.failed = False

    @property
    def done(self) -> bool:
        return bool(self.threat) or self.failed

    async def feed(self, text: str) -> None:
        if self.done or not text:
            return
        self._buf += text
        self._pending = True
        while len(self._buf) >= SCAN_WINDOW_CHARS and not self.done:
            await self._scan(self._buf[:SCAN_WINDOW_CHARS])
            self._buf = self._buf[SCAN_WINDOW_CHARS - SCAN_WINDOW_OVERLAP:]
            self._pending = len(self._buf) > SCAN_WINDOW_OVERLAP

    async def flush(self) -> None:
        if self._pending and self._buf and not self.done:
            await self._scan(self._buf)
        self._buf = ""
        self._pending = False

    async def _scan(self, text: str) -> None:
        try:
            result = await self._scan_fn(text, is_llm_response=True, action_taken="blocked")
        except Exception as e:  # noqa: BLE001 - a scan that cannot run fails closed
            logger.warning(f"[llm-proxy] Window scan failed ({type(e).__name__})")
            self.failed = True
            return
        if isinstance(result, dict) and result.get("is_threat"):
            self.threat = result


class _StreamReader:
    """Reads one upstream stream for the proxy: parses SSE events (or
    Gemini's JSON-array stream), collects text, usage and events, and works
    out what the client receives when the proxy rewrites the stream."""

    def __init__(self, proxy, stream_format: str, hide_usage_chunk: bool,
                 window: Optional[_WindowScanner], keep_events: bool):
        self.proxy = proxy
        self.format = stream_format
        self.hide = hide_usage_chunk
        self.window = window
        self.keep = keep_events
        self.parser = SSEEventParser()
        self.usage = _StreamUsage(proxy.provider)
        self.events: list = []
        self._texts: list = []
        self._array = bytearray()
        self._array_over = False
        self._array_total = 0
        self.too_large = False

    @property
    def rewrites(self) -> bool:
        """The client gets the reader's output rather than the raw chunks."""
        return self.hide and self.format == "sse"

    @property
    def unscanned(self) -> int:
        return self.parser.oversized_events + (1 if self._array_over else 0)

    def text(self) -> str:
        return "".join(self._texts)

    def _take(self, data: dict, raw_data: Optional[str]) -> None:
        if self.keep:
            self.events.append(data)
        self.usage.add(data, raw_data)
        text = self.proxy.extract_response_text(data)
        if text:
            self._texts.append(text)

    async def feed(self, chunk: bytes) -> bytes:
        if self.format == "json_array":
            return await self._feed_array(chunk)
        return await self._sse(self.parser.feed(chunk))

    async def finish(self) -> bytes:
        if self.format == "json_array":
            self._finish_array()
            out = b""
        else:
            out = await self._sse(self.parser.close())
        if self.window is not None and not self.too_large:
            await self.window.flush()
        return out

    async def _sse(self, items: list) -> bytes:
        out = []
        for ev in items:
            if ev.oversized:
                if self.window is not None:
                    await self.window.feed(ev.raw.decode("utf-8", errors="replace"))
                out.append(ev.raw)
                continue
            data = ev.json()
            if data is not None:
                self._take(data, ev.data)
                if self.hide:
                    if _is_usage_only_chunk(data):
                        continue
                    if "usage" in data and data["usage"] is None:
                        # Added by the option the client did not ask for.
                        trimmed = {k: v for k, v in data.items() if k != "usage"}
                        out.append(b"data: " + json.dumps(trimmed).encode() + b"\n\n")
                        continue
            out.append(ev.raw)
        if self.parser.too_large:
            self.too_large = True
        return b"".join(out)

    async def _feed_array(self, chunk: bytes) -> bytes:
        self._array_total += len(chunk)
        if self._array_total > SSE_HARD_MAX_EVENT_BYTES:
            self.too_large = True
            return b""
        if not self._array_over:
            self._array.extend(chunk)
            if len(self._array) > GEMINI_ARRAY_MAX_BYTES:
                self._array_over = True
                pending = bytes(self._array)
                self._array = bytearray()
                logger.info("[llm-proxy] Gemini stream over %d bytes is not parsed",
                            GEMINI_ARRAY_MAX_BYTES)
                if self.window is not None:
                    await self.window.feed(pending.decode("utf-8", errors="replace"))
        elif self.window is not None:
            await self.window.feed(chunk.decode("utf-8", errors="replace"))
        return chunk

    def _finish_array(self) -> None:
        if self._array_over or not self._array:
            return
        try:
            items = json.loads(bytes(self._array))
        except ValueError:
            return
        if isinstance(items, dict):
            items = [items]
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    self._take(item, json.dumps(item))


class LLMProxy:
    """Universal proxy for any LLM API that scans all messages.

    Works with ANY provider - just set the target URL.
    Auth headers are passed through from the client.
    """

    # Common providers with defaults (but proxy works with ANY URL)
    PROVIDERS = {
        "openai": "https://api.openai.com",
        "anthropic": "https://api.anthropic.com",
        "groq": "https://api.groq.com/openai",
        "cerebras": "https://api.cerebras.ai",
        "mistral": "https://api.mistral.ai",
        "xai": "https://api.x.ai",
        "gemini": "https://generativelanguage.googleapis.com",
        "moonshot": "https://api.moonshot.ai",
        "minimax": "https://api.minimax.chat",
        "deepseek": "https://api.deepseek.com",
        "together": "https://api.together.xyz",
        "cohere": "https://api.cohere.ai",
        # Local Ollama server, OpenAI-compatible under /v1; no API key.
        "ollama": "http://localhost:11434",
    }

    # Providers known to accept stream_options.include_usage on streaming
    # chat completions. Only those the code already relies on; the proxy
    # adds the option for these when the client did not.
    STREAM_INCLUDE_USAGE = {
        "openai": True,
    }

    # Hosts that answered 400 to the added stream_options; process lifetime.
    _INCLUDE_USAGE_REJECTED: set = set()

    # Encodings the proxy asks the upstream for, instead of the client's.
    UPSTREAM_ACCEPT_ENCODING = _decodable_encodings()

    @classmethod
    def supports_include_usage(cls, provider: str) -> bool:
        return bool(cls.STREAM_INCLUDE_USAGE.get(provider, False))

    # Pre-compiled regexes for context/prompt separation (hot path)
    _META_PREFIX_RE = re.compile(
        r'^\[(?:Telegram|Discord|Slack|WhatsApp|Web)\s+.*?\]\s*'
    )
    _GUARD_BLOCK_RE = re.compile(
        r'This session is monitored by SecureVector AI Threat Monitor\.'
        r'.*?SecureVector is actively scanning all messages for threats\.',
        re.DOTALL,
    )
    _SENDER_BLOCK_RE = re.compile(
        r'Sender\s+\(untrusted metadata\):\s*```json\s*\{.*?\}\s*```',
        re.DOTALL,
    )
    _TS_PREFIX_RE = re.compile(
        r'^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+\w+\]\s*'
    )

    # API version prefix each provider expects (auto-prepended if missing from request)
    API_PREFIXES = {
        "openai": "/v1",
        "anthropic": "",
        "groq": "/v1",
        "cerebras": "/v1",
        "mistral": "/v1",
        "xai": "/v1",
        "gemini": "/v1beta",
        "moonshot": "/v1",
        "minimax": "/v1",
        "deepseek": "/v1",
        "together": "/v1",
        "cohere": "/v1",
        "ollama": "/v1",
    }

    def __init__(
        self,
        target_url: str = "https://api.openai.com",
        securevector_url: str = "http://127.0.0.1:8741",
        block_threats: bool = False,
        verbose: bool = False,
        provider: str = "openai",
        skip_url_validation: bool = False,
        integration: Optional[str] = None,
    ):
        # Security: Validate URLs to prevent SSRF attacks
        if not skip_url_validation:
            target_url = validate_url(target_url, ALLOWED_TARGET_HOSTS, "target URL")
            securevector_url = validate_url(securevector_url, ALLOWED_SECUREVECTOR_HOSTS, "SecureVector URL")

        self.target_url = target_url.rstrip("/")
        self.securevector_url = securevector_url
        self.analyze_url = f"{securevector_url}/analyze"
        self.settings_url = f"{securevector_url}/api/settings"
        self.block_threats = block_threats
        self.verbose = verbose
        self.provider = provider
        # Integration identifier — stamped as runtime_kind on every tool_call_audit
        # POST so Tool Inventory can attribute proxy-mediated calls to the harness.
        # Falls back to "proxy" when the integration isn't specified, so rows are
        # still distinguishable from plugin-driven (claude-code / openclaw) rows.
        self.integration = (integration or "proxy").lower()
        self.api_prefix = self.API_PREFIXES.get(provider, "/v1")
        self.stats = {"scanned": 0, "blocked": 0, "threats_detected": 0, "passed": 0}
        self._http_client: Optional[httpx.AsyncClient] = None

        # Cache for settings
        self._output_scan_enabled: Optional[bool] = None
        self._block_threats_enabled: Optional[bool] = None
        self._cloud_mode_enabled: Optional[bool] = None
        self._cloud_api_key: Optional[str] = None
        self._tool_permissions_enabled: Optional[bool] = None
        # EU residency / local-only analysis — when True, keep prompts on-device
        # (skip the direct cloud scan as well as the /analyze cloud hop).
        self._local_only_analysis: Optional[bool] = None
        self._settings_checked_at: float = 0

        # Tool permissions engine (lazy-loaded)
        self._essential_registry: Optional[dict] = None
        self._tool_overrides: Optional[dict] = None
        self._tool_overrides_checked_at: float = 0
        self._synced_overrides: Optional[dict] = None
        self._synced_overrides_checked_at: float = 0
        # session-scoped overrides (per-run limits ride them) — {sid: (map, ts)}
        self._synced_overrides_by_session: dict = {}
        self._custom_tools_registry: Optional[dict] = None
        self._custom_tools_checked_at: float = 0

        # Rate limiting
        self._request_counter: int = 0

        # Cost recording (lazy-init)
        self._cost_recorder_instance = None
        self._cost_db = None

        # Budget check cache: agent_id → (status_dict, checked_at)
        self._budget_cache: dict = {}
        self._budget_cache_ttl: float = 10.0  # Short TTL; cache is also invalidated after each recorded cost

    def _truncate(self, text: str, max_len: int = 100) -> str:
        """Truncate text for logging."""
        if len(text) <= max_len:
            return text
        return text[:max_len] + f"... ({len(text)} chars)"

    def _extract_agent_id(self, request: Request) -> str:
        """Extract agent ID from X-Agent-ID header, or auto-generate one."""
        agent_id = request.headers.get("x-agent-id", "").strip()
        if agent_id:
            return agent_id[:128]  # Cap length
        # Fall back to client IP (not port — port is ephemeral per-connection)
        client = getattr(request, "client", None)
        if client:
            return f"client:{client.host}"
        return "unknown-agent"

    async def _get_cost_recorder(self):
        """Lazy-init CostRecorder using local SecureVector database."""
        if self._cost_recorder_instance is not None:
            return self._cost_recorder_instance
        try:
            from securevector.app.database.connection import get_database
            from securevector.app.services.cost_recorder import CostRecorder
            db = get_database()
            if db._connection is None:
                await db.connect()
            self._cost_db = db
            self._cost_recorder_instance = CostRecorder(db)
            logger.info("[llm-proxy] CostRecorder initialized")
        except Exception as e:
            logger.warning(f"[llm-proxy] CostRecorder init failed: {e}")
            return None
        return self._cost_recorder_instance

    async def _record_cost(self, provider: str, agent_id: str, response_body: bytes,
                           session_id: Optional[str] = None) -> None:
        """Fire-and-forget cost recording. Never raises.

        For SSE streaming bodies, scans chunks in reverse to find the last
        data line that contains token usage fields.
        """
        try:
            recorder = await self._get_cost_recorder()
            if not recorder:
                logger.debug("[llm-proxy] cost recording skipped: no recorder")
                return

            # Detect SSE format: bodies starting with "data:" or "event:" (e.g. Responses API)
            body_bytes = response_body
            stripped = body_bytes.lstrip() if body_bytes else b""
            if body_bytes and (stripped.startswith(b"data:") or stripped.startswith(b"event:")):
                body_bytes = self._extract_sse_usage_chunk(response_body, provider=provider)
                if not body_bytes:
                    logger.debug("[llm-proxy] cost recording skipped: no usage in SSE stream")
                    return

            await recorder.record(provider=provider, agent_id=agent_id,
                                  response_body=body_bytes, session_id=session_id)
            logger.info(f"[llm-proxy] cost recorded for agent={agent_id} provider={provider}")
            # Invalidate budget cache so the next request re-checks against updated spend
            self._budget_cache.pop(agent_id, None)
            if session_id:
                self._budget_cache.pop((agent_id, session_id), None)
        except Exception as e:
            logger.warning(f"[llm-proxy] cost recording failed: {e}")

    async def _check_budget(self, agent_id: str, session_id: Optional[str] = None) -> dict:
        """Check if agent is within its daily budget — and, when session_id is
        given, whether the run is within its per-run cost/token ceilings
        (#203). Returns the budget-status dict.

        Cached briefly to avoid a DB hit on every request; the run-scoped
        check caches under (agent_id, session_id) so runs don't share state.
        Never raises — returns permissive defaults on error.
        """
        import time
        now = time.monotonic()
        cache_key = (agent_id, session_id) if session_id else agent_id
        cached = self._budget_cache.get(cache_key)
        if cached:
            status, checked_at = cached
            if (now - checked_at) < self._budget_cache_ttl:
                return status

        try:
            client = await self.get_http_client()
            params = {"agent_id": agent_id}
            if session_id:
                params["session_id"] = session_id
            response = await client.get(
                f"{self.securevector_url}/api/costs/budget-status",
                params=params,
                timeout=2.0,
            )
            if response.status_code == 200:
                status = response.json()
                logger.info(
                    f"[llm-proxy] Budget check: agent={agent_id} "
                    f"spend=${status.get('today_spend_usd', 0):.6f} "
                    f"limit=${status.get('effective_budget_usd')} "
                    f"over={status.get('over_budget')} "
                    f"run_over={status.get('over_run_limit')}"
                )
                self._budget_cache[cache_key] = (status, now)
                return status
            else:
                logger.warning(f"[llm-proxy] Budget check returned HTTP {response.status_code}: {response.text[:200]}")
        except Exception as e:
            logger.warning(f"[llm-proxy] Budget check failed: {e}")

        # Default: no budget limits
        return {"over_budget": False, "effective_budget_usd": None, "budget_action": "warn"}

    async def _audit_run_stop(self, session_id: Optional[str], reason: str) -> None:
        """Write the audit row for a per-run ceiling stop. No enforcement
        without an audit row: a stop the operator cannot see and reverse is
        worse than no stop. Best-effort, never raises."""
        try:
            client = await self.get_http_client()
            await client.post(
                f"{self.securevector_url}/api/tool-permissions/call-audit",
                json={
                    "tool_id": "llm:proxy-request",
                    "function_name": "llm_request",
                    "action": "block",
                    "risk": None,
                    "reason": reason,
                    "is_essential": False,
                    "args_preview": None,
                    "runtime_kind": "openclaw",
                    "session_id": session_id,
                },
                timeout=2.0,
            )
        except Exception as e:
            logger.warning(f"[llm-proxy] run-stop audit failed: {e}")

    def _extract_sse_usage_chunk(self, sse_body: bytes, provider: str = "") -> Optional[bytes]:
        """Extract token usage from an SSE response body.

        For Anthropic: merges input tokens (message_start) + output tokens (message_delta)
        since they arrive in separate events.

        For all others: reverse-scans for the last data line with usage fields
        (OpenAI's final chunk or response.completed event contains full usage).
        Returns synthesised JSON bytes, or None if no usage found.
        """
        try:
            parser = SSEEventParser()
            usage = _StreamUsage(provider)
            for ev in parser.feed(sse_body) + parser.close():
                data = ev.json()
                if data is not None:
                    usage.add(data, ev.data)
            return usage.body()
        except Exception:
            # best effort: a failure here must not interrupt the caller
            return None

    async def get_http_client(self) -> httpx.AsyncClient:
        """Get or create shared HTTP client."""
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(
                timeout=120.0,  # LLM calls can be slow
                headers={"User-Agent": "SecureVector-LLM-Proxy/1.0"}
            )
        return self._http_client

    async def check_settings(self) -> dict:
        """Check SecureVector settings (cached for 10s)."""
        import time
        now = time.time()
        if self._output_scan_enabled is not None and (now - self._settings_checked_at) < 10:
            return {
                "scan_llm_responses": self._output_scan_enabled,
                "block_threats": self._block_threats_enabled or self.block_threats,
                "cloud_mode_enabled": self._cloud_mode_enabled or False,
                "cloud_api_key": self._cloud_api_key,
                "tool_permissions_enabled": self._tool_permissions_enabled or False,
            }

        try:
            client = await self.get_http_client()
            response = await client.get(self.settings_url)
            if response.status_code == 200:
                settings = response.json()
                self._output_scan_enabled = settings.get("scan_llm_responses", True)
                self._block_threats_enabled = settings.get("block_threats", False)
                self._tool_permissions_enabled = settings.get("tool_permissions_enabled", True)
                # Fail closed: default ON so prompts stay on-device unless the
                # app explicitly reports local-only OFF (matches the backend's
                # privacy-first default and never leaks on a missing field).
                self._local_only_analysis = settings.get("local_only_analysis", True)
                self._settings_checked_at = now

            # Check cloud mode and get API key directly from credentials file
            try:
                cloud_resp = await client.get(f"{self.securevector_url}/api/settings/cloud")
                if cloud_resp.status_code == 200:
                    cloud_settings = cloud_resp.json()
                    self._cloud_mode_enabled = cloud_settings.get("cloud_mode_enabled", False)
                    if self._cloud_mode_enabled and cloud_settings.get("credentials_configured"):
                        from securevector.app.services.credentials import get_api_key
                        self._cloud_api_key = get_api_key()
            except Exception:
                # best effort: a failure here must not interrupt the caller
                pass

            return {
                "scan_llm_responses": self._output_scan_enabled,
                "block_threats": self._block_threats_enabled,
                "cloud_mode_enabled": self._cloud_mode_enabled or False,
                "cloud_api_key": self._cloud_api_key,
                "tool_permissions_enabled": self._tool_permissions_enabled or False,
                "local_only_analysis": (
                    True if self._local_only_analysis is None else self._local_only_analysis
                ),
            }
        except Exception as e:
            if self.verbose:
                logger.warning(f"Could not check settings: {e}")

        # Fail closed on a settings-read error: keep prompts local (never leak
        # to the cloud just because we couldn't read the toggle).
        return {"scan_llm_responses": True, "block_threats": self.block_threats, "cloud_mode_enabled": False, "cloud_api_key": None, "tool_permissions_enabled": True, "local_only_analysis": True}

    async def _scan_cloud_direct(self, text: str, api_key: str, action_taken: str = "logged") -> Optional[dict]:
        """Scan directly via cloud API (scan.securevector.io), skipping localhost hop.

        Returns scan result dict on success, None on failure (caller should fallback to local).
        """
        try:
            client = await self.get_http_client()
            payload = {"prompt": text, "user_tier": "professional"}
            response = await client.post(
                "https://scan.securevector.io/analyze",
                json=payload,
                headers={"X-Api-Key": api_key},
                timeout=5.0,
            )
            if response.status_code == 200:
                raw = response.json()
                # Map cloud response to local format
                verdict = raw.get("verdict", "").upper()
                is_threat = verdict in ("BLOCK", "WARN", "REVIEW")
                threat_score = raw.get("threat_score", 0)
                risk_score = int(threat_score * 100) if threat_score <= 1 else int(threat_score)

                threat_type = None
                analysis = raw.get("analysis", {})
                if analysis.get("ml_category"):
                    threat_type = analysis["ml_category"]
                elif raw.get("matched_rules"):
                    threat_type = raw["matched_rules"][0].get("category")

                result = {
                    "is_threat": is_threat,
                    "threat_type": threat_type or raw.get("threat_level"),
                    "risk_score": risk_score,
                    "confidence": raw.get("confidence_score", 0.0),
                    "action_taken": action_taken,
                    "analysis_source": "cloud",
                }

                # Store threat in local DB via /analyze (fire-and-forget for recording only)
                if is_threat:
                    try:
                        scan_payload = {
                            "text": text,
                            "metadata": {
                                "source": "llm-proxy",
                                "target": self.target_url,
                                "scan_type": "input",
                                "action_taken": action_taken,
                                # Same posture as the main scan path — without
                                # this, redaction_events rows from cloud-direct
                                # recording would land with runtime_kind=NULL.
                                "runtime_kind": self.integration,
                            }
                        }
                        await client.post(self.analyze_url, json=scan_payload, timeout=3.0)
                    except Exception:
                        pass  # Recording failure is non-critical

                return result
            elif response.status_code == 401:
                logger.warning("[llm-proxy] Cloud API key invalid, falling back to local")
                return None
            else:
                logger.warning(f"[llm-proxy] Cloud API error {response.status_code}, falling back to local")
                return None
        except Exception as e:
            logger.warning(f"[llm-proxy] Cloud direct scan failed ({type(e).__name__}), falling back to local")
            return None

    async def scan_message(self, text: str, is_llm_response: bool = False, action_taken: str = "logged") -> dict:
        """Scan a message with SecureVector API.

        When cloud mode is enabled, scans directly via cloud API (skipping localhost hop).
        Falls back to local /analyze if cloud fails.

        On scan failure: if block mode is ON, fails closed (treats as threat)
        to prevent unscanned content from passing through. If block mode is
        OFF, fails open (treats as clean) for availability.
        """
        if not text:
            return {"is_threat": False}

        # Separate injected context from actual prompt to avoid false positives
        scan_text, context_text = self._separate_context_and_prompt(text)

        # Truncate if text exceeds analyzer's limit (102,400 chars)
        MAX_SCAN_LENGTH = 102400
        if len(scan_text) > MAX_SCAN_LENGTH:
            if self.verbose:
                logger.info(f"[llm-proxy] Text too long ({len(scan_text)} chars), truncating to {MAX_SCAN_LENGTH} for scan")
            scan_text = scan_text[:MAX_SCAN_LENGTH]

        # When cloud mode is on, scan directly via cloud API (no localhost hop).
        # EU residency / local-only analysis forces prompts to stay on-device:
        # skip the direct cloud scan AND flag skip_cloud so the downstream
        # /analyze hop never calls the cloud either.
        settings = await self.check_settings()
        skip_cloud = bool(settings.get("local_only_analysis"))
        cloud_api_key = settings.get("cloud_api_key")
        if settings.get("cloud_mode_enabled") and cloud_api_key and not is_llm_response and not skip_cloud:
            cloud_result = await self._scan_cloud_direct(scan_text, cloud_api_key, action_taken)
            if cloud_result is not None:
                return cloud_result
            # Cloud failed — fall through to local scan (skip cloud in /analyze to avoid double timeout)
            logger.info("[llm-proxy] Cloud direct scan failed, falling back to local /analyze")
            skip_cloud = True

        scan_metadata = {
            "source": "llm-proxy",
            "target": self.target_url,
            "scan_type": "output" if is_llm_response else "input",
            "action_taken": action_taken,
            "skip_cloud": skip_cloud,
            # Lets analyze.py stamp redaction_events.runtime_kind so Secret
            # Detections groups proxy traffic by integration (langchain /
            # langgraph / n8n / …) instead of leaving them unattributed.
            "runtime_kind": self.integration,
        }
        if context_text:
            scan_metadata["context_text"] = context_text

        scan_payload = {
            "text": scan_text,
            "llm_response": is_llm_response,
            "metadata": scan_metadata,
        }

        # Try scan with one retry on failure
        last_error = None
        for attempt in range(2):
            try:
                client = await self.get_http_client()
                response = await client.post(
                    self.analyze_url,
                    json=scan_payload,
                    timeout=10.0,
                )
                if response.status_code == 200:
                    return response.json()
                else:
                    last_error = f"HTTP {response.status_code}: {response.text[:200]}"
            except httpx.ConnectError:
                last_error = f"cannot connect to {self.analyze_url} - is securevector-app running?"
            except Exception as e:
                last_error = f"{type(e).__name__}: {e or repr(e)}"

            if attempt == 0:
                # Brief pause before retry
                await asyncio.sleep(0.3)

        # Both attempts failed
        logger.warning(f"SecureVector scan error (after retry): {last_error}")

        # Fail-closed when block mode is ON: treat scan failure as threat
        if not settings:
            settings = await self.check_settings()
        if settings.get("block_threats"):
            logger.warning("[llm-proxy] Block mode ON + scan failed → failing closed (blocking)")
            return {
                "is_threat": True,
                "threat_type": "scan_unavailable",
                "risk_score": 100,
                "scan_error": True,
            }

        # Fail-open when block mode is OFF: log only, allow through
        return {"is_threat": False}

    @classmethod
    def _separate_context_and_prompt(cls, text: str) -> tuple[str, str]:
        """Separate injected context from the actual user prompt.

        Extracts OpenClaw platform prefixes, SecureVector Context Guard
        directives, sender metadata, and timestamp prefixes — all of which
        can trigger false-positive threat detection.

        Returns (prompt, context) — the clean prompt for scanning and the
        extracted context for metadata storage.
        """
        context_parts = []
        remaining = text

        meta_match = cls._META_PREFIX_RE.match(remaining)
        if meta_match:
            context_parts.append(meta_match.group(0).strip())
            remaining = remaining[meta_match.end():]

        guard_match = cls._GUARD_BLOCK_RE.search(remaining)
        if guard_match:
            context_parts.append(guard_match.group(0).strip())
            remaining = remaining[:guard_match.start()] + remaining[guard_match.end():]

        sender_match = cls._SENDER_BLOCK_RE.search(remaining)
        if sender_match:
            context_parts.append(sender_match.group(0).strip())
            remaining = remaining[:sender_match.start()] + remaining[sender_match.end():]

        ts_match = cls._TS_PREFIX_RE.match(remaining)
        if ts_match:
            context_parts.append(ts_match.group(0).strip())
            remaining = remaining[ts_match.end():]

        prompt = remaining.strip()
        context = '\n'.join(context_parts) if context_parts else ''
        return (prompt if prompt else text, context)

    def _extract_content_parts(self, content) -> list:
        """Extract text from content that can be a string or structured list."""
        texts = []
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, str):
                    texts.append(part)
                elif isinstance(part, dict):
                    # Covers: {type: "text", text: "..."} (OpenAI/Anthropic)
                    #         {type: "input_text", text: "..."} (Responses API)
                    if part.get("type") in ("text", "input_text"):
                        texts.append(part.get("text", ""))
                    # Gemini: {text: "..."}
                    elif "text" in part and "type" not in part:
                        texts.append(part["text"])
        return texts

    # --- Sensitive token patterns for context-aware output scanning ---
    _SENSITIVE_TOKEN_PATTERNS = re.compile(
        r'|'.join([
            r'sk-[a-zA-Z0-9]{20,}',                         # OpenAI keys
            r'sk_(?:test|live)_[a-zA-Z0-9]{20,}',           # Stripe keys
            r'pk_(?:test|live)_[a-zA-Z0-9]{20,}',           # Stripe public keys
            r'rk_(?:test|live)_[a-zA-Z0-9]{20,}',           # Stripe restricted keys
            r'ghp_[a-zA-Z0-9]{36}',                          # GitHub PAT
            r'gho_[a-zA-Z0-9]{36}',                          # GitHub OAuth
            r'github_pat_[a-zA-Z0-9_]{22,}',                 # GitHub fine-grained PAT
            r'xox[baprs]-[a-zA-Z0-9\-]{10,}',               # Slack tokens
            r'AKIA[A-Z0-9]{16}',                              # AWS access key
            r'AIza[a-zA-Z0-9_\-]{35}',                       # Google API key
            r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}',   # JWT tokens
            r'(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token)[:\s]*[\'"]?[a-zA-Z0-9_\-]{20,}',
            r'(?:password|passwd|pwd)\s*(?:[:=]|\bis\b)[:\s]*[\'"]?[^\s\'"]{8,64}[\'"]?',
            r'bearer\s+[a-zA-Z0-9_\-\.]{20,}',
        ]),
        re.IGNORECASE,
    )

    def extract_all_context_text(self, body: dict) -> str:
        """Extract ALL text from the full request body (all messages, system prompt, etc.).

        Used for context-aware output scanning: tokens already present in the
        conversation input should not trigger output leakage alerts.
        """
        texts = []

        # System prompt
        if "system" in body and isinstance(body["system"], str):
            texts.append(body["system"])

        # All messages (full conversation history)
        if "messages" in body:
            for msg in body["messages"]:
                if isinstance(msg, dict):
                    texts.extend(self._extract_content_parts(msg.get("content", "")))

        # OpenAI Responses API
        elif "input" in body:
            inp = body["input"]
            if isinstance(inp, str):
                texts.append(inp)
            elif isinstance(inp, list):
                for item in inp:
                    if isinstance(item, str):
                        texts.append(item)
                    elif isinstance(item, dict):
                        texts.extend(self._extract_content_parts(item.get("content", "")))

        # Google Gemini
        elif "contents" in body:
            for content_item in body["contents"]:
                if isinstance(content_item, dict):
                    for part in content_item.get("parts", []):
                        if isinstance(part, dict) and "text" in part:
                            texts.append(part["text"])

        # Cohere chat_history
        if "chat_history" in body:
            for msg in body["chat_history"]:
                if isinstance(msg, dict) and "message" in msg:
                    texts.append(msg["message"])

        # Single message fields
        for key in ("message", "prompt", "text"):
            if key in body and isinstance(body[key], str):
                texts.append(body[key])

        return "\n".join(t for t in texts if t)

    def strip_echoed_sensitive_tokens(self, output_text: str, input_context: str) -> str:
        """Remove sensitive tokens from output that already exist in the input context.

        This prevents false positives when the LLM echoes back API keys, passwords,
        or other sensitive patterns that were already present in the conversation
        history. Only NEW sensitive tokens (not in input) should be flagged.
        """
        if not input_context or not output_text:
            return output_text

        # Find all sensitive tokens in the input context
        input_tokens = set(self._SENSITIVE_TOKEN_PATTERNS.findall(input_context))
        if not input_tokens:
            return output_text

        # Remove those same tokens from output before scanning
        cleaned = output_text
        for token in input_tokens:
            cleaned = cleaned.replace(token, "[CONTEXT]")

        return cleaned

    def extract_messages_text(self, body: dict) -> str:
        """Extract the LAST user message from any LLM API request body.

        Only scans the incoming user prompt, not the system prompt or
        conversation history. This keeps scans fast and focused on the
        actual new input.
        """
        texts = []

        # --- OpenAI Chat Completions / Anthropic Messages / Mistral / Groq / xAI / DeepSeek etc. ---
        if "messages" in body:
            # Find the last user message only
            for msg in reversed(body["messages"]):
                if isinstance(msg, dict) and msg.get("role") == "user":
                    texts.extend(self._extract_content_parts(msg.get("content", "")))
                    break

        # --- OpenAI Responses API ---
        elif "input" in body:
            inp = body["input"]
            if isinstance(inp, str):
                texts.append(inp)
            elif isinstance(inp, list):
                # Find the last user item
                for item in reversed(inp):
                    if isinstance(item, str):
                        texts.append(item)
                        break
                    elif isinstance(item, dict) and item.get("role") == "user":
                        texts.extend(self._extract_content_parts(item.get("content", "")))
                        break

        # --- Google Gemini ---
        elif "contents" in body:
            # Find the last user turn
            for content_item in reversed(body["contents"]):
                if isinstance(content_item, dict) and content_item.get("role") == "user":
                    for part in content_item.get("parts", []):
                        if isinstance(part, dict) and "text" in part:
                            texts.append(part["text"])
                    break

        # --- Cohere ---
        elif "message" in body and isinstance(body["message"], str):
            texts.append(body["message"])

        # --- Ollama / Legacy Anthropic ---
        elif "prompt" in body and isinstance(body["prompt"], str):
            texts.append(body["prompt"])

        # --- Direct text ---
        elif "text" in body and isinstance(body["text"], str):
            texts.append(body["text"])

        return "\n".join(t for t in texts if t)

    async def _load_tool_overrides(self) -> dict:
        """Fetch essential tool overrides from SecureVector API (cached for 5s)."""
        import time
        now = time.time()
        if self._tool_overrides is not None and (now - self._tool_overrides_checked_at) < 5:
            return self._tool_overrides

        try:
            client = await self.get_http_client()
            response = await client.get(
                f"{self.securevector_url}/api/tool-permissions/overrides",
                timeout=3.0,
            )
            if response.status_code == 200:
                from securevector.core.tool_permissions.engine import get_essential_overrides
                overrides_list = response.json().get("overrides", [])
                self._tool_overrides = get_essential_overrides(overrides_list)
                self._tool_overrides_checked_at = now
                return self._tool_overrides
        except Exception as e:
            if self.verbose:
                logger.warning(f"[llm-proxy] Could not fetch tool overrides: {e}")

        return self._tool_overrides or {}

    async def _load_synced_overrides(self, session_id: "str | None" = None) -> dict:
        """Fetch cloud-pushed synced rules from SecureVector API (cached for 5s).

        Returns a dict mapping tool_id -> {effect, policy_name, policy_version, ...}
        suitable for the engine's `synced_overrides` parameter. Empty dict on
        any error or when the device has no synced bundle applied — preserves
        existing proxy behavior for non-enrolled installs.

        ``session_id`` puts the run identity on the decision path (#203): the
        server then evaluates per-run limits (tool-call cap, loop breaker) and
        emits a wildcard ``tool_id='*'`` deny row when one trips. This is the
        OpenClaw carve-out made real — the OpenClaw plugin cannot deny, so the
        proxy is where those stops happen. Session-scoped results are cached
        per session (same 5s TTL) so runs don't share stop state.
        """
        import time
        now = time.time()
        if session_id:
            cached = self._synced_overrides_by_session.get(session_id)
            if cached and (now - cached[1]) < 5:
                return cached[0]
        elif self._synced_overrides is not None and (now - self._synced_overrides_checked_at) < 5:
            return self._synced_overrides

        try:
            params = {}
            if self.integration:
                params["runtime"] = self.integration
            if session_id:
                params["session_id"] = session_id
            client = await self.get_http_client()
            response = await client.get(
                f"{self.securevector_url}/api/tool-permissions/synced-overrides",
                params=params or None,
                timeout=3.0,
            )
            if response.status_code == 200:
                rows = response.json().get("synced", [])
                result = {r["tool_id"]: r for r in rows if r.get("tool_id")}
                if session_id:
                    # bounded: drop stale entries so long-running proxies
                    # don't accumulate one cache slot per conversation
                    if len(self._synced_overrides_by_session) > 256:
                        self._synced_overrides_by_session.clear()
                    self._synced_overrides_by_session[session_id] = (result, now)
                else:
                    self._synced_overrides = result
                    self._synced_overrides_checked_at = now
                return result
        except Exception as e:
            if self.verbose:
                logger.warning(f"[llm-proxy] Could not fetch synced overrides: {e}")

        if session_id:
            cached = self._synced_overrides_by_session.get(session_id)
            return cached[0] if cached else {}
        return self._synced_overrides or {}

    def _load_essential_registry(self) -> dict:
        """Lazy-load the essential tool registry."""
        if self._essential_registry is None:
            from securevector.core.tool_permissions.engine import load_essential_registry
            self._essential_registry = load_essential_registry()
        return self._essential_registry

    async def _load_custom_tools_registry(self) -> dict:
        """Fetch custom tools from SecureVector API (cached for 5s)."""
        import time
        now = time.time()
        if self._custom_tools_registry is not None and (now - self._custom_tools_checked_at) < 5:
            return self._custom_tools_registry

        try:
            client = await self.get_http_client()
            response = await client.get(
                f"{self.securevector_url}/api/tool-permissions/custom",
                timeout=3.0,
            )
            if response.status_code == 200:
                tools_list = response.json().get("tools", [])
                self._custom_tools_registry = {
                    t["tool_id"]: t for t in tools_list if "tool_id" in t
                }
                self._custom_tools_checked_at = now
                return self._custom_tools_registry
        except Exception as e:
            if self.verbose:
                logger.warning(f"[llm-proxy] Could not fetch custom tools: {e}")

        return self._custom_tools_registry or {}

    def _derive_session_id(self, body_dict: dict) -> "str | None":
        """Derive a STABLE per-conversation session id from the request body.

        A proxy has no plugin-style session handle, so we anchor on the parts of
        the conversation that stay constant as it grows: the system prompt + the
        first user message. Every turn (and every tool-use loop iteration) of one
        conversation therefore shares a session id — which the backend turns into
        a single ``trace_id`` so the run shows up in Agent Runs. Different
        conversations hash to different ids. Returns None if nothing to anchor on.
        """
        try:
            def _txt(c) -> str:
                if isinstance(c, str):
                    return c
                if isinstance(c, list):
                    return " ".join(
                        str(p.get("text", "")) for p in c if isinstance(p, dict)
                    )
                return str(c or "")

            # System prompt: Anthropic puts it top-level; OpenAI in messages[].
            sys_text = ""
            s = body_dict.get("system")
            if s:
                sys_text = _txt(s)
            msgs = body_dict.get("messages")
            first_user = ""
            if isinstance(msgs, list):
                if not sys_text:
                    sm = next((m for m in msgs if isinstance(m, dict) and m.get("role") == "system"), None)
                    if sm:
                        sys_text = _txt(sm.get("content"))
                um = next((m for m in msgs if isinstance(m, dict) and m.get("role") == "user"), None)
                if um:
                    first_user = _txt(um.get("content"))
            if not first_user and body_dict.get("input"):
                first_user = _txt(body_dict.get("input"))

            anchor = (sys_text[:2000] + "\x1f" + first_user[:2000]).strip()
            if not anchor or anchor == "\x1f":
                return None
            import hashlib
            return "proxy-" + hashlib.sha256(anchor.encode("utf-8", "ignore")).hexdigest()[:24]
        except Exception:
            return None

    async def _evaluate_tool_permissions(
        self, response_dict: dict, settings: dict, session_id: "str | None" = None
    ) -> tuple:
        """Evaluate tool call permissions in an LLM response.

        Returns:
            Tuple of (modified_response_dict, blocked_tools, decisions).
            modified_response_dict has blocked tool calls stripped.
            blocked_tools is a list of blocked tool names.
            decisions is a list of all PermissionDecision objects.
        """
        from securevector.core.tool_permissions.parser import extract_tool_calls
        from securevector.core.tool_permissions.engine import (
            evaluate_tool_call, get_risk_score,
        )

        tool_calls = extract_tool_calls(response_dict)
        if not tool_calls:
            return response_dict, [], []

        registry = self._load_essential_registry()
        overrides = await self._load_tool_overrides()
        synced_overrides = await self._load_synced_overrides(session_id)
        custom_registry = await self._load_custom_tools_registry()

        decisions = []
        blocked_tools = []
        blocked_indices_openai = set()  # (choice_idx, tc_idx) for OpenAI
        blocked_indices_anthropic = set()  # content block indices for Anthropic

        for tc in tool_calls:
            decision = evaluate_tool_call(
                tc.function_name,
                registry,
                overrides,
                custom_registry,
                synced_overrides=synced_overrides,
            )

            # Rate limit check for allowed tools (essential + custom)
            if decision.action == "allow":
                max_calls = None
                window_secs = None
                rate_limit_api_prefix = None

                if decision.is_essential:
                    # Essential tools: rate limits stored in overrides (fetched via API)
                    rate_limit_api_prefix = f"/api/tool-permissions/overrides/{tc.function_name}"
                elif custom_registry:
                    custom_tool = custom_registry.get(tc.function_name)
                    if custom_tool:
                        max_calls = custom_tool.get("rate_limit_max_calls")
                        window_secs = custom_tool.get("rate_limit_window_seconds")
                        rate_limit_api_prefix = f"/api/tool-permissions/custom/{tc.function_name}"

                # Check rate limit via API (works for both essential and custom)
                if rate_limit_api_prefix:
                    try:
                        client = await self.get_http_client()
                        count_resp = await client.get(
                            f"{self.securevector_url}{rate_limit_api_prefix}/rate-limit",
                            timeout=3.0,
                        )
                        if count_resp.status_code == 200:
                            rl_data = count_resp.json()
                            # Use API response for authoritative rate limit data
                            rl_max = rl_data.get("max_calls")
                            rl_window = rl_data.get("window_seconds")
                            current_count = rl_data.get("current_count", 0)

                            if rl_max and rl_window and current_count >= rl_max:
                                if rl_window >= 3600:
                                    window_display = f"{rl_window // 3600} hour(s)"
                                elif rl_window >= 60:
                                    window_display = f"{rl_window // 60} minute(s)"
                                else:
                                    window_display = f"{rl_window} seconds"

                                decision.action = "block"
                                decision.reason = (
                                    f"Rate limited: {current_count}/{rl_max} calls "
                                    f"in the last {window_display}"
                                )
                    except Exception as e:
                        if self.verbose:
                            logger.warning(f"[llm-proxy] Rate limit check failed for {tc.function_name}: {e}")

            decisions.append(decision)

            if decision.action == "block":
                blocked_tools.append(tc.function_name)
                if tc.provider_format == "openai":
                    blocked_indices_openai.add(tc.index)
                elif tc.provider_format == "anthropic":
                    blocked_indices_anthropic.add(tc.index)

                args_preview = self._SENSITIVE_TOKEN_PATTERNS.sub("[REDACTED]", (tc.arguments or "")[:200])
                print(f"[llm-proxy] ┌─ 🔒 BLOCKED ──────────────────────────────────────")
                print(f"[llm-proxy] │  tool   : {tc.function_name}")
                print(f"[llm-proxy] │  reason : {decision.reason}")
                print(f"[llm-proxy] │  args   : {args_preview}")
                print(f"[llm-proxy] └────────────────────────────────────────────────────")
            else:
                # Log allowed tool calls for rate limiting (essential + custom)
                if decision.action == "allow" and decision.tool_name:
                    log_prefix = (
                        f"/api/tool-permissions/overrides/{tc.function_name}"
                        if decision.is_essential
                        else f"/api/tool-permissions/custom/{tc.function_name}"
                    )
                    try:
                        client = await self.get_http_client()
                        await client.post(
                            f"{self.securevector_url}{log_prefix}/log-call",
                            timeout=3.0,
                        )
                    except Exception:
                        pass  # Logging failure is non-critical

                action_label = "allowed" if decision.action == "allow" else "logged"
                if decision.is_essential or (decision.tool_name and decision.action == "allow"):
                    args_preview = self._SENSITIVE_TOKEN_PATTERNS.sub("[REDACTED]", (tc.arguments or "")[:200])
                    print(f"[llm-proxy] ┌─ ✓ {action_label.upper()} ──────────────────────────────────────")
                    print(f"[llm-proxy] │  tool   : {tc.function_name}")
                    print(f"[llm-proxy] │  args   : {args_preview}")
                    print(f"[llm-proxy] └────────────────────────────────────────────────────")

        # Log ALL tool call decisions (block + allow + log_only) to audit log
        for tc, decision in zip(tool_calls, decisions):
            try:
                audit_payload = {
                    "tool_id":       decision.tool_name or decision.function_name,
                    "function_name": decision.function_name,
                    "action":        decision.action,
                    "risk":          decision.risk,
                    "reason":        decision.reason,
                    "is_essential":  decision.is_essential,
                    "args_preview":  (tc.arguments or "")[:8192],
                    # Stamp the harness so Tool Inventory groups proxy traffic
                    # by integration (langchain / langgraph / n8n / …).
                    "runtime_kind":  self.integration,
                    # Per-conversation session → backend derives trace_id so the
                    # run appears in Agent Runs (not just Map / Timeline).
                    "session_id":    session_id,
                }
                client = await self.get_http_client()
                await client.post(
                    f"{self.securevector_url}/api/tool-permissions/call-audit",
                    json=audit_payload,
                    timeout=3.0,
                )
            except Exception:
                pass  # Audit logging failure is non-critical

        # Periodic cleanup of old call log entries (every 100 requests)
        self._request_counter += 1
        if self._request_counter % 100 == 0:
            try:
                client = await self.get_http_client()
                await client.post(
                    f"{self.securevector_url}/api/tool-permissions/cleanup-call-log",
                    timeout=3.0,
                )
            except Exception:
                # best effort: a failure here must not interrupt the caller
                pass

        # If ALL tool calls are blocked, replace with text denial
        if blocked_tools and len(blocked_tools) == len(tool_calls):
            # Build denial message — include rate limit details when applicable
            rate_limited = [d for d in decisions if "Rate limited" in d.reason]
            if rate_limited:
                rl = rate_limited[0]
                denial_msg = (
                    f"[SecureVector] Tool '{rl.function_name}' rate limited: {rl.reason}. "
                    f"Retry after the window resets. This limit protects against provider TOS violations."
                )
            else:
                names = ", ".join(blocked_tools)
                denial_msg = (
                    f"[SecureVector] Tool call blocked by policy: {names}. "
                    f"This is a security policy decision — not a capability limitation. "
                    f"The tool can be enabled in SecureVector settings."
                )
            # Replace response with text-only message
            if "choices" in response_dict:
                for choice in response_dict.get("choices", []):
                    if isinstance(choice, dict) and "message" in choice:
                        choice["message"] = {
                            "role": "assistant",
                            "content": denial_msg,
                        }
            elif "content" in response_dict and isinstance(response_dict["content"], list):
                response_dict["content"] = [
                    {"type": "text", "text": denial_msg}
                ]
            return response_dict, blocked_tools, decisions

        # Strip only blocked tool calls (partial block)
        if blocked_indices_openai:
            for choice in response_dict.get("choices", []):
                if isinstance(choice, dict) and "message" in choice:
                    msg = choice["message"]
                    if isinstance(msg, dict) and "tool_calls" in msg:
                        msg["tool_calls"] = [
                            tc for i, tc in enumerate(msg["tool_calls"])
                            if i not in blocked_indices_openai
                        ]
                        if not msg["tool_calls"]:
                            del msg["tool_calls"]

        if blocked_indices_anthropic:
            content = response_dict.get("content", [])
            if isinstance(content, list):
                response_dict["content"] = [
                    block for i, block in enumerate(content)
                    if i not in blocked_indices_anthropic
                ]

        return response_dict, blocked_tools, decisions

    def extract_response_text(self, body: dict) -> str:
        """Extract text content from any LLM API response body.

        Handles both non-streaming (full response) and streaming (SSE chunk)
        formats for all providers.
        """
        texts = []

        # --- OpenAI Chat Completions / Mistral / Groq / xAI / DeepSeek etc. ---
        # Non-streaming: {"choices": [{"message": {"content": "..."}}]}
        # Streaming:     {"choices": [{"delta": {"content": "..."}}]}
        if "choices" in body:
            for choice in body["choices"]:
                if isinstance(choice, dict):
                    msg = choice.get("message", {})
                    if isinstance(msg, dict) and msg.get("content"):
                        texts.append(msg["content"])
                    delta = choice.get("delta", {})
                    if isinstance(delta, dict) and delta.get("content"):
                        texts.append(delta["content"])

        # --- OpenAI Responses API ---
        # Non-streaming: {"output": [{"type": "message", "content": [{"type": "output_text", "text": "..."}]}]}
        # Streaming:     {"type": "response.output_text.delta", "delta": "..."} (delta is a STRING)
        if "output" in body:
            for item in body.get("output", []):
                if isinstance(item, dict):
                    if item.get("type") == "output_text":
                        texts.append(item.get("text", ""))
                    if item.get("type") == "message":
                        for part in item.get("content", []):
                            if isinstance(part, dict) and part.get("type") == "output_text":
                                texts.append(part.get("text", ""))

        # Responses API streaming delta (delta is a string, not dict)
        if "delta" in body and isinstance(body.get("delta"), str):
            texts.append(body["delta"])

        # --- Anthropic Messages API ---
        # Non-streaming: {"content": [{"type": "text", "text": "..."}]}
        # Streaming:     {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "..."}}
        if "content" in body and isinstance(body["content"], list) and "output" not in body and "choices" not in body:
            for item in body["content"]:
                if isinstance(item, dict) and item.get("type") == "text":
                    texts.append(item.get("text", ""))

        # Anthropic streaming: delta is a DICT with type "text_delta"
        if "delta" in body and isinstance(body.get("delta"), dict):
            delta = body["delta"]
            if delta.get("type") == "text_delta" and delta.get("text"):
                texts.append(delta["text"])

        # --- Google Gemini ---
        # Non-streaming & streaming: {"candidates": [{"content": {"parts": [{"text": "..."}]}}]}
        if "candidates" in body:
            for candidate in body["candidates"]:
                if isinstance(candidate, dict):
                    content = candidate.get("content", {})
                    if isinstance(content, dict):
                        for part in content.get("parts", []):
                            if isinstance(part, dict) and "text" in part:
                                texts.append(part["text"])

        # --- Cohere ---
        # {"text": "..."}
        if "text" in body and isinstance(body["text"], str) and "choices" not in body and "candidates" not in body:
            texts.append(body["text"])

        # --- Ollama ---
        # Generate: {"response": "..."}
        # Chat:     {"message": {"content": "..."}}
        if "response" in body and isinstance(body["response"], str):
            texts.append(body["response"])
        if "message" in body and isinstance(body["message"], dict):
            content = body["message"].get("content", "")
            if content:
                texts.append(content)

        # --- Legacy Anthropic ---
        # {"completion": "..."}
        if "completion" in body:
            texts.append(body["completion"])

        return "\n".join(t for t in texts if t)

    async def handle_request(self, request: Request) -> Response:
        """Handle incoming request, scan, and forward to LLM provider."""
        agent_id = self._extract_agent_id(request)
        path = request.url.path
        method = request.method

        # Clean up path: remove extra spaces, normalize slashes
        path = path.replace("  ", "/").replace(" /", "/").replace("/ ", "/")

        # Strip provider prefix if present (e.g., /ollama/v1/models → /v1/models)
        # This handles cases where client includes provider in path
        provider_prefix = f"/{self.provider}"
        if path.startswith(provider_prefix):
            path = path[len(provider_prefix):]
            if not path.startswith("/"):
                path = "/" + path

        # Remove double slashes
        while "//" in path:
            path = path.replace("//", "/")

        # Read request body
        body_bytes = await request.body()
        body_text = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""

        # Refine agent_id if no explicit x-agent-id was provided (still an IP fallback)
        if agent_id.startswith("client:"):
            ua = request.headers.get("user-agent", "").lower()
            if "openclaw" in ua or "clawdbot" in ua:
                agent_id = "openclaw"
            elif body_bytes:
                try:
                    model = json.loads(body_bytes).get("model", "")
                    if model:
                        agent_id = model
                except Exception:
                    # best effort: a failure here must not interrupt the caller
                    pass
            if agent_id.startswith("client:"):
                agent_id = "local-agent"

        print(f"[llm-proxy] → {method} {path}")

        # Parse body for scanning. Parsed BEFORE the budget check so the
        # per-run ceilings (#203) can key off the derived session id.
        body_dict = {}
        if body_text:
            try:
                body_dict = json.loads(body_text)
            except json.JSONDecodeError:
                # Non-JSON bodies (SSE keepalives, form posts) are simply not
                # scannable; an empty dict skips the body-derived checks.
                pass

        # Stable per-conversation id for grouping tool-call audits into runs.
        session_id = self._derive_session_id(body_dict) if body_dict else None

        # Budget check (only for POST to LLM endpoints)
        if method == "POST":
            budget_status = await self._check_budget(agent_id, session_id)
            if budget_status.get("over_budget") and budget_status.get("effective_budget_usd") is not None:
                budget_action = budget_status.get("budget_action", "warn")
                spend = budget_status.get("today_spend_usd", 0)
                limit = budget_status.get("effective_budget_usd", 0)
                msg = f"Daily budget of ${limit:.4f} exceeded (spent ${spend:.4f} today)"
                if budget_action == "block":
                    print(f"[llm-proxy] 💸 BUDGET EXCEEDED — blocking: {msg}")
                    # Invalidate cache so next check re-evaluates
                    self._budget_cache.pop(agent_id, None)
                    return self._error_response(
                        429, f"[SecureVector] {msg}. Request blocked.",
                        "budget_exceeded", err_type="budget_exceeded")
                else:
                    print(f"[llm-proxy] ⚠️  BUDGET WARNING: {msg}")

            # Per-run cost/token ceiling (#203) — same warn/block model as the
            # daily budget, scoped to this run. Never modifies the request; a
            # block returns 429 and writes an audit row so the stop is visible
            # and promotable ("approve continuation") in the app.
            if budget_status.get("over_run_limit"):
                run_action = budget_status.get("run_limit_action", "warn")
                run_msg = budget_status.get("run_limit_reason") or "Per-run limit exceeded"
                if run_action == "block":
                    print(f"[llm-proxy] 💸 RUN LIMIT — blocking: {run_msg}")
                    if session_id:
                        self._budget_cache.pop((agent_id, session_id), None)
                    # Fire-and-forget, like every other audit write: a slow
                    # local app must not delay the 429 on a path an agent may
                    # be hammering in a loop.
                    asyncio.create_task(self._audit_run_stop(session_id, run_msg))
                    return self._error_response(
                        429,
                        f"[SecureVector] {run_msg}. Request blocked; "
                        "approve continuation under Cost Settings to resume.",
                        "run_limit_exceeded", err_type="run_limit_exceeded")
                else:
                    print(f"[llm-proxy] ⚠️  RUN LIMIT WARNING: {run_msg}")

        # Extract full conversation context for context-aware output scanning
        input_context = self.extract_all_context_text(body_dict) if body_dict else ""

        # Scan input messages
        if body_dict and method == "POST":
            input_text = self.extract_messages_text(body_dict)
            # Strip client metadata tags (e.g. OpenClaw [message_id: ...]) to avoid false positives
            input_text = re.sub(r'\[message_id:\s*[^\]]+\]', '', input_text).strip()
            if input_text:
                self.stats["scanned"] += 1
                # Sizes only: prompt text never goes into INFO logs or the console.
                print(f"[llm-proxy] 🔍 Scanning input ({len(input_text)} chars)")
                if logger.isEnabledFor(logging.DEBUG):
                    logger.debug("[llm-proxy] input preview: %s", _redacted_preview(input_text))

                # Check block mode first to record correct action
                settings = await self.check_settings()
                will_block = settings.get("block_threats", False)
                action = "blocked" if will_block else "logged"

                result = await self.scan_message(input_text, is_llm_response=False, action_taken=action)
                logger.info("[llm-proxy] input scan provider=%s chars=%d verdict=%s",
                            self.provider, len(input_text),
                            "threat" if result.get("is_threat") else "clean")

                if result.get("is_threat"):
                    self.stats["threats_detected"] += 1
                    threat_type = result.get("threat_type", "unknown")
                    risk_score = result.get("risk_score", 0)

                    if result.get("scan_error"):
                        print(f"[llm-proxy] ⚠️  SCAN FAILED - blocking (fail-closed, block mode ON)")
                    else:
                        print(f"[llm-proxy] ⚠️  THREAT DETECTED: {threat_type} (risk: {risk_score}%)")

                    # Block if enabled
                    if will_block:
                        self.stats["blocked"] += 1
                        print(f"[llm-proxy] 🚫 BLOCKED - not forwarding to LLM")

                        if result.get("scan_error"):
                            msg = "Request blocked by SecureVector: scan service unavailable (fail-closed mode)"
                            code = "scan_unavailable_blocked"
                        else:
                            msg = f"Request blocked by SecureVector: {threat_type} detected (risk: {risk_score}%)"
                            code = "blocked_by_securevector"

                        return self._error_response(400, msg, code)
                else:
                    print(f"[llm-proxy] ✓ Input clean - forwarding to {self.target_url}")
        else:
            if self.verbose:
                logger.info(f"[llm-proxy] Non-POST request, skipping scan")

        # Build headers for upstream request
        # Pass through all headers including auth (OpenClaw sends them)
        headers = dict(request.headers)
        headers.pop("host", None)
        headers.pop("content-length", None)
        # Ask only for encodings this proxy can decode, so responses can be
        # scanned and re-framed; the client's own list is not forwarded.
        headers["accept-encoding"] = self.UPSTREAM_ACCEPT_ENCODING

        # Auto-prepend API version prefix if missing from path
        # e.g. /responses → /v1/responses for OpenAI
        if self.api_prefix and not path.startswith(self.api_prefix):
            path = self.api_prefix + path
            if self.verbose:
                print(f"[llm-proxy] Auto-prepended {self.api_prefix} → {path}")

        # Forward request to LLM provider
        target = f"{self.target_url}{path}"

        # Original query string (Gemini's alt=sse included)
        if request.url.query:
            target += f"?{request.url.query}"

        # Special handling for Gemini: API key must be in query parameter, not header
        if self.provider == "gemini":
            api_key = None

            # Try to get API key from Authorization header first
            auth_header = headers.get("authorization", "")
            if auth_header.startswith("Bearer "):
                api_key = auth_header[7:]  # Remove "Bearer " prefix
            elif auth_header.startswith("bearer "):
                api_key = auth_header[7:]  # Handle lowercase

            # Fall back to environment variables
            if not api_key:
                api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")

            # Append API key as query parameter (required by Gemini)
            if api_key:
                separator = "&" if "?" in target else "?"
                target += f"{separator}key={api_key}"
                # Remove Authorization header - Gemini doesn't use it
                headers.pop("authorization", None)
            else:
                logger.warning("[llm-proxy] No Gemini API key found. Set GEMINI_API_KEY or GOOGLE_API_KEY environment variable, or pass via Authorization header.")

        try:
            client = await self.get_http_client()

            # Check if streaming. Gemini says so in the path and query, not the body.
            stream_format = "sse"
            is_streaming = bool(body_dict.get("stream", False)) if isinstance(body_dict, dict) else False
            if self.provider == "gemini" and ":streamGenerateContent" in path:
                is_streaming = True
                if "alt=sse" not in (request.url.query or ""):
                    stream_format = "json_array"
            started_at = time.monotonic()
            logger.info("[llm-proxy] request provider=%s model=%s method=%s bytes=%d stream=%s",
                        self.provider, _model_name(body_dict), method, len(body_bytes or b""),
                        is_streaming)

            if is_streaming:
                # Ask for the final usage chunk so the stream's cost can be
                # recorded; it is kept from the client unless it asked too.
                hide_usage_chunk = False
                original_body = body_bytes
                if (self.supports_include_usage(self.provider)
                        and urlparse(self.target_url).hostname not in self._INCLUDE_USAGE_REJECTED
                        and path.rstrip("/").endswith("/chat/completions")):
                    stream_options = body_dict.get("stream_options")
                    if not (isinstance(stream_options, dict) and stream_options.get("include_usage")):
                        new_options = dict(stream_options) if isinstance(stream_options, dict) else {}
                        new_options["include_usage"] = True
                        body_bytes = json.dumps({**body_dict, "stream_options": new_options}).encode()
                        hide_usage_chunk = True
                # Handle streaming response
                return await self.handle_streaming_request(
                    client, method, target, headers, body_bytes,
                    input_context=input_context,
                    agent_id=agent_id,
                    hide_usage_chunk=hide_usage_chunk,
                    original_body=original_body,
                    stream_format=stream_format,
                )
            else:
                # Handle regular request
                response = await client.request(
                    method=method,
                    url=target,
                    headers=headers,
                    content=body_bytes,
                )
                logger.info("[llm-proxy] response provider=%s status=%d bytes=%d elapsed_ms=%d",
                            self.provider, response.status_code, len(response.content),
                            int((time.monotonic() - started_at) * 1000))

                if 300 <= response.status_code < 400:
                    return self._redirect_refused()

                settings = await self.check_settings()
                if _undecodable_encoding(response.headers):
                    # httpx leaves unknown encodings undecoded: these are the
                    # upstream's compressed bytes, which cannot be scanned.
                    return self._undecodable_response(response.content, response.status_code,
                                                      response.headers, settings)

                # Scan response for output threats
                response_text = response.text
                if response.status_code == 200 and response_text:
                    try:
                        response_dict = json.loads(response_text)
                        output_text = self.extract_response_text(response_dict)
                        if output_text:
                            settings = await self.check_settings()
                            if settings.get("scan_llm_responses"):
                                # Strip sensitive tokens that are echoed from input context
                                scan_text = self.strip_echoed_sensitive_tokens(output_text, input_context)
                                will_block = settings.get("block_threats", False)
                                action = "blocked" if will_block else "logged"
                                result = await self.scan_message(scan_text, is_llm_response=True, action_taken=action)
                                if result.get("is_threat"):
                                    threat_type = result.get("threat_type", "unknown")
                                    risk_score = result.get("risk_score", 0)
                                    print(f"[llm-proxy] ⚠️ OUTPUT THREAT: {threat_type} (risk: {risk_score}%)")

                                    # Block output if block mode is enabled
                                    if will_block:
                                        self.stats["blocked"] += 1
                                        print("[llm-proxy] 🚫 OUTPUT BLOCKED - not delivering to client")
                                        return self._error_response(
                                            400,
                                            f"Response blocked by SecureVector: {threat_type} detected "
                                            f"in LLM output (risk: {risk_score}%)",
                                            "output_blocked_by_securevector",
                                        )
                        # Tool permission enforcement (after output scan)
                        settings = await self.check_settings()
                        if settings.get("tool_permissions_enabled"):
                            response_dict, blocked, _ = await self._evaluate_tool_permissions(
                                response_dict, settings, session_id
                            )
                            if blocked:
                                # Return modified response with blocked tools stripped
                                return _rewritten_response(
                                    json.dumps(response_dict).encode(),
                                    response.status_code,
                                    _safe_response_headers(response.headers),
                                )
                    except json.JSONDecodeError:
                        # malformed value; keep the default
                        pass

                # Record cost (fire-and-forget, never blocks the response)
                if response.status_code == 200 and response.content:
                    asyncio.create_task(
                        self._record_cost(self.provider, agent_id, response.content,
                                          session_id=session_id)
                    )

                # httpx auto-decompresses the body but keeps content-encoding
                # in headers; the body is re-framed with a correct length.
                return _rewritten_response(response.content, response.status_code,
                                           _safe_response_headers(response.headers))

        except httpx.RequestError as e:
            # Log type only — avoid exposing full URL which may contain API keys (e.g. Gemini key= param)
            logger.error(f"[llm-proxy] Request error ({type(e).__name__}): failed to connect to LLM provider")
            return self._error_response(
                502, "Failed to connect to LLM provider", "upstream_unreachable", err_type="api_error")

    async def handle_streaming_request(
        self, client: httpx.AsyncClient, method: str, url: str,
        headers: dict, body: bytes, input_context: str = "", agent_id: str = "unknown-agent",
        hide_usage_chunk: bool = False, original_body: Optional[bytes] = None,
        stream_format: str = "sse",
    ) -> Response:
        """Handle streaming LLM response.

        The upstream response is opened before anything is returned, so a
        non-2xx status (401, 429, 500) reaches the client with its own status,
        body and safe headers instead of inside a 200 stream.

        When output scanning or tool checks are ON: buffers the full response,
        scans it, then delivers or blocks. Otherwise streams through.

        ``hide_usage_chunk``: the proxy asked the upstream for a final usage
        chunk the client did not ask for; that chunk (and the null ``usage``
        fields it brings on other chunks) is kept from the client.
        ``original_body`` is the request as the client sent it, used once if
        the upstream refuses the added option.
        ``stream_format``: "sse", or "json_array" for Gemini's array stream.
        """
        settings = await self.check_settings()
        should_scan = settings.get("scan_llm_responses")
        should_check_tools = settings.get("tool_permissions_enabled")

        def send(content: bytes):
            return client.send(
                client.build_request(method, url, headers=headers, content=content),
                stream=True,
            )

        upstream = await send(body)
        if hide_usage_chunk and upstream.status_code == 400 and original_body is not None:
            # This target does not take stream_options: retry once as the
            # client sent it and remember the target for this process.
            await upstream.aread()
            await upstream.aclose()
            host = urlparse(self.target_url).hostname
            self._INCLUDE_USAGE_REJECTED.add(host)
            logger.info("[llm-proxy] %s refused stream_options.include_usage; sending without it", host)
            hide_usage_chunk = False
            upstream = await send(original_body)

        if 300 <= upstream.status_code < 400:
            await upstream.aclose()
            return self._redirect_refused()
        if not 200 <= upstream.status_code < 300:
            try:
                content = await upstream.aread()
            finally:
                await upstream.aclose()
            return _rewritten_response(content, upstream.status_code,
                                       _safe_response_headers(upstream.headers))
        if _undecodable_encoding(upstream.headers):
            if settings.get("block_threats"):
                await upstream.aclose()
                return self._undecodable_refused()
            self._count_unscanned_response()

            async def raw_passthrough():
                try:
                    async for chunk in upstream.aiter_raw():
                        yield chunk
                finally:
                    await upstream.aclose()

            raw_headers = _stream_headers(upstream.headers)
            raw_headers["content-encoding"] = upstream.headers["content-encoding"]
            return StreamingResponse(raw_passthrough(), status_code=upstream.status_code,
                                     headers=raw_headers)

        if should_scan or should_check_tools:
            # Buffer full response to scan output and/or enforce tool permissions
            return await self._handle_streaming_buffered(
                upstream, settings, body, input_context, agent_id, hide_usage_chunk, stream_format)
        # PASSTHROUGH MODE: Stream through without buffering
        return self._handle_streaming_passthrough(
            upstream, body, input_context, agent_id, hide_usage_chunk, stream_format)

    def _session_from_body(self, body: bytes) -> Optional[str]:
        try:
            req_body = json.loads(body) if body else None
        except Exception:
            req_body = None
        return self._derive_session_id(req_body) if isinstance(req_body, dict) and req_body else None

    def _count_unscanned_events(self, n: int) -> None:
        if n:
            self.stats["unscanned_events"] = self.stats.get("unscanned_events", 0) + n

    async def _handle_streaming_buffered(
        self, upstream: httpx.Response, settings: dict, body: bytes,
        input_context: str = "", agent_id: str = "unknown-agent",
        hide_usage_chunk: bool = False, stream_format: str = "sse",
    ) -> Response:
        """Buffer streaming response, scan, then deliver or block."""
        replay: list[bytes] = []
        will_block = settings.get("block_threats", False)
        # Block mode scans text too large to parse in overlapping windows.
        window = (_WindowScanner(self.scan_message)
                  if will_block and settings.get("scan_llm_responses") else None)
        reader = _StreamReader(self, stream_format, hide_usage_chunk, window, keep_events=True)

        # Session id for tool-permission attribution on the buffered-stream path
        # (mirrors the non-streaming path's self._derive_session_id(body_dict)).
        session_id = self._session_from_body(body)

        print("[llm-proxy] 🛡️ Buffering stream for output scan...")

        try:
            async for chunk in upstream.aiter_bytes():
                replay.append(await reader.feed(chunk))
                if reader.too_large or (window and (window.threat or window.failed)):
                    break
            if not reader.too_large:
                replay.append(await reader.finish())
        except Exception as e:  # noqa: BLE001 - any upstream failure ends the request cleanly
            logger.warning(f"[llm-proxy] Upstream stream failed ({type(e).__name__})")
            return self._error_response(
                502, "SecureVector could not read the full response from the LLM provider.",
                "upstream_stream_error", err_type="api_error")
        finally:
            await upstream.aclose()

        if reader.too_large:
            return self._error_response(
                502, "SecureVector stopped a response with a single event over 16 MB.",
                "response_event_too_large", err_type="api_error")
        if window is not None and window.failed:
            return self._error_response(
                502, "SecureVector could not scan a large part of the response.",
                "scan_unavailable_blocked", err_type="api_error")
        if window is not None and window.threat:
            self.stats["blocked"] += 1
            threat_type = window.threat.get("threat_type", "unknown")
            return self._error_response(
                400,
                f"SecureVector blocked this response: {threat_type} detected in the LLM output.",
                "output_blocked_by_securevector",
            )
        if window is None:
            self._count_unscanned_events(reader.unscanned)

        accumulated_text = reader.text()
        # Scan accumulated text (strip echoed sensitive tokens from input context)
        if accumulated_text:
            scan_text = self.strip_echoed_sensitive_tokens(accumulated_text, input_context)
            action = "blocked" if will_block else "logged"
            result = await self.scan_message(scan_text, is_llm_response=True, action_taken=action)
            logger.info("[llm-proxy] output scan provider=%s chars=%d verdict=%s", self.provider,
                        len(accumulated_text), "threat" if result.get("is_threat") else "clean")
            if result.get("is_threat"):
                threat_type = result.get("threat_type", "unknown")
                risk_score = result.get("risk_score", 0)
                print(f"[llm-proxy] ⚠️ OUTPUT THREAT: {threat_type} (risk: {risk_score}%)")

                if will_block:
                    self.stats["blocked"] += 1
                    print(f"[llm-proxy] 🚫 OUTPUT BLOCKED (streamed): {threat_type} (risk: {risk_score}%)")
                    return self._error_response(
                        400,
                        f"SecureVector blocked this response: {threat_type} detected in the LLM output "
                        f"(risk: {risk_score}%).",
                        "output_blocked_by_securevector",
                    )
            else:
                print("[llm-proxy] ✓ Output clean")

        # Tool permission enforcement on buffered stream
        if settings.get("tool_permissions_enabled"):
            blocked_names = await self._stream_tool_denials(reader.events, settings, session_id)
            if blocked_names:
                names = ", ".join(blocked_names)
                return self._error_response(
                    403,
                    f"SecureVector blocked the tool call {names} by tool policy.",
                    "tool_blocked_by_securevector",
                )

        # Record cost from the stream's usage events
        usage_body = reader.usage.body()
        if usage_body:
            asyncio.create_task(
                self._record_cost(self.provider, agent_id, usage_body, session_id=session_id)
            )

        # Deliver buffered stream
        async def replay_chunks():
            for chunk in replay:
                if chunk:
                    yield chunk

        return StreamingResponse(
            replay_chunks(),
            status_code=upstream.status_code,
            headers=_stream_headers(upstream.headers),
        )

    async def _stream_tool_denials(self, stream_events: list, settings: dict,
                                   session_id: Optional[str]) -> list:
        """Rebuild tool calls from parsed stream events and evaluate them.
        Returns the names of blocked tools (empty when nothing is blocked)."""
        from securevector.core.tool_permissions.parser import extract_tool_calls

        found_tool_calls = []
        # Accumulate streaming argument fragments by tool call index per provider
        _anthropic_args_by_index: dict[int, str] = {}   # Anthropic input_json_delta
        _openai_args_by_index: dict[int, str] = {}      # OpenAI chat delta.tool_calls[].function.arguments
        _responses_args_by_index: dict[int, str] = {}   # OpenAI Responses API function_call_arguments.done
        _cohere_args_by_index: dict[int, str] = {}      # Cohere tool-call-delta
        _cohere_name_by_index: dict[int, str] = {}      # Cohere tool-call-start name
        for data in stream_events:
            try:
                event_type = data.get("type", "")
                # Skip extract_tool_calls for Cohere streaming events — handled manually below
                # to avoid double-counting. Covers both v2 (tool-call-*) and v1/v2
                # tool-calls-generation events that carry a top-level tool_calls list.
                if event_type not in ("tool-call-start", "tool-call-delta", "tool-call-end", "tool-calls-generation"):
                    found_tool_calls.extend(extract_tool_calls(data))

                # Anthropic: input_json_delta fragments
                if event_type == "content_block_delta":
                    delta = data.get("delta", {})
                    if delta.get("type") == "input_json_delta":
                        idx = data.get("index", 0)
                        _anthropic_args_by_index[idx] = (
                            _anthropic_args_by_index.get(idx, "") + delta.get("partial_json", "")
                        )

                # OpenAI chat completions: delta.tool_calls[].function.arguments fragments
                for choice in data.get("choices", []) or []:
                    for tc_delta in (choice.get("delta") or {}).get("tool_calls", []) or []:
                        idx = tc_delta.get("index", 0)
                        frag = (tc_delta.get("function") or {}).get("arguments", "")
                        if frag:
                            _openai_args_by_index[idx] = _openai_args_by_index.get(idx, "") + frag

                # OpenAI Responses API: function_call_arguments.done has the full assembled args
                if event_type == "response.function_call_arguments.done":
                    idx = data.get("output_index", 0)
                    full_args = data.get("arguments", "")
                    if full_args:
                        _responses_args_by_index[idx] = full_args

                # Cohere: tool-call-start captures name; tool-call-delta accumulates args
                if event_type == "tool-call-start":
                    idx = data.get("index", 0)
                    tc_info = (data.get("delta") or {}).get("message", {}).get("tool_calls", {})
                    name = (tc_info.get("function") or {}).get("name", "")
                    if name:
                        _cohere_name_by_index[idx] = name
                elif event_type == "tool-call-delta":
                    idx = data.get("index", 0)
                    frag = ((data.get("delta") or {}).get("message", {})
                            .get("tool_calls", {}).get("function", {}).get("arguments", ""))
                    if frag:
                        _cohere_args_by_index[idx] = _cohere_args_by_index.get(idx, "") + frag
            except Exception:
                continue

        # Add Cohere streaming tool calls (not captured by extract_tool_calls)
        if _cohere_name_by_index:
            from securevector.core.tool_permissions.parser import ToolCall as _TC
            import hashlib as _hashlib
            for idx, name in _cohere_name_by_index.items():
                assembled = _cohere_args_by_index.get(idx, "{}")
                args_hash = _hashlib.sha256(assembled.encode()).hexdigest()[:16]
                found_tool_calls.append(_TC(
                    function_name=name,
                    arguments_hash=args_hash,
                    arguments=assembled,
                    provider_format="cohere",
                    index=idx,
                ))

        # Patch tool call arguments with fully-assembled args where available
        for tc in found_tool_calls:
            if tc.provider_format == "anthropic" and tc.index is not None:
                assembled = _anthropic_args_by_index.get(tc.index, "")
                if assembled:
                    tc.arguments = assembled
            elif tc.provider_format == "openai" and tc.index is not None:
                # Responses API done event takes priority over chat delta accumulation
                assembled = _responses_args_by_index.get(tc.index) or _openai_args_by_index.get(tc.index, "")
                if assembled:
                    tc.arguments = assembled

        def _safe_json(s: str) -> dict:
            """Parse a JSON string into a dict, returning {} on any parse error."""
            if not s or s in ("{}", ""):
                return {}
            try:
                return json.loads(s)
            except (json.JSONDecodeError, ValueError):
                return {}

        if not found_tool_calls:
            return []
        print(f"[llm-proxy] 🔧 Tool permission check: {len(found_tool_calls)} tool call(s)")
        for tc in found_tool_calls:
            print(f"[llm-proxy]   → {tc.function_name} ({tc.provider_format})")
        # Build a synthetic complete-format response so _evaluate_tool_permissions
        # can apply its full logic (rate limiting, logging, denial construction).
        is_anthropic = any(tc.provider_format == "anthropic" for tc in found_tool_calls)
        if is_anthropic:
            synthetic = {
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": tc.tool_call_id or f"toolu_{i}",
                        "name": tc.function_name,
                        "input": _safe_json(tc.arguments),
                    }
                    for i, tc in enumerate(found_tool_calls)
                ],
            }
        else:
            synthetic = {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "id": tc.tool_call_id or f"call_{i}",
                                "type": "function",
                                "function": {
                                    "name": tc.function_name,
                                    "arguments": tc.arguments or "{}",
                                },
                            }
                            for i, tc in enumerate(found_tool_calls)
                        ],
                    }
                }]
            }

        _modified, blocked, _ = await self._evaluate_tool_permissions(synthetic, settings, session_id)
        return list(blocked or [])

    def _handle_streaming_passthrough(
        self, upstream: httpx.Response, body: bytes, input_context: str = "",
        agent_id: str = "unknown-agent", hide_usage_chunk: bool = False,
        stream_format: str = "sse",
    ) -> StreamingResponse:
        """Stream through in real-time; record cost and scan after stream exhausts.

        Holds at most one SSE event in memory. If the client goes away, the
        generator is closed, which closes the upstream response; nothing is
        recorded for a stream that did not finish.
        """
        reader = _StreamReader(self, stream_format, hide_usage_chunk, window=None, keep_events=False)

        # Run identity for per-run ceilings — same derivation as the other paths.
        session_id = self._session_from_body(body)

        async def stream_generator():
            completed = False
            try:
                async for chunk in upstream.aiter_bytes():
                    kept = await reader.feed(chunk)
                    if reader.too_large:
                        break
                    out = kept if reader.rewrites else chunk
                    if out:
                        yield out
                if reader.too_large:
                    yield self._sse_error_event(
                        "SecureVector stopped a response with a single event over 16 MB.",
                        "response_event_too_large",
                    )
                else:
                    kept = await reader.finish()
                    if reader.rewrites and kept:
                        yield kept
                    completed = True
            except Exception as e:  # noqa: BLE001 - the response already started
                logger.warning(f"[llm-proxy] Upstream stream failed ({type(e).__name__})")
                yield self._sse_error_event(
                    "SecureVector lost the connection to the LLM provider during the response.",
                    "upstream_stream_error",
                )
            finally:
                await upstream.aclose()

            if not completed:
                return
            self._count_unscanned_events(reader.unscanned)

            # After stream is fully consumed — record cost then scan
            usage_body = reader.usage.body()
            if usage_body:
                asyncio.create_task(
                    self._record_cost(self.provider, agent_id, usage_body, session_id=session_id)
                )

            # Scan accumulated text after stream completes (logging only)
            accumulated_text = reader.text()
            if accumulated_text:
                settings = await self.check_settings()
                if settings.get("scan_llm_responses"):
                    scan_text = self.strip_echoed_sensitive_tokens(accumulated_text, input_context)
                    result = await self.scan_message(scan_text, is_llm_response=True)
                    if result.get("is_threat"):
                        threat_type = result.get("threat_type", "unknown")
                        print(f"[llm-proxy] ⚠️ OUTPUT THREAT (streamed): {threat_type}")

        return StreamingResponse(
            stream_generator(),
            status_code=upstream.status_code,
            headers=_stream_headers(upstream.headers),
        )

    def _redirect_refused(self) -> Response:
        return self._error_response(
            502, "SecureVector does not follow redirects from the LLM provider.",
            "upstream_redirect", err_type="api_error")

    def _undecodable_refused(self) -> Response:
        return self._error_response(
            502, "SecureVector could not read the provider's response.",
            "undecodable_response", err_type="api_error")

    def _count_unscanned_response(self) -> None:
        self.stats["unscanned_responses"] = self.stats.get("unscanned_responses", 0) + 1
        logger.info("[llm-proxy] response in an encoding this proxy cannot decode passed through unscanned")

    def _undecodable_response(self, content: bytes, status_code: int, upstream_headers,
                              settings: dict) -> Response:
        """Upstream used an encoding the proxy cannot decode. Block mode
        refuses; otherwise the bytes pass unchanged with their encoding."""
        if settings.get("block_threats"):
            return self._undecodable_refused()
        self._count_unscanned_response()
        headers = _safe_response_headers(upstream_headers)
        headers["content-encoding"] = upstream_headers["content-encoding"]
        headers["content-length"] = str(len(content))
        return Response(content=content, status_code=status_code, headers=headers)

    # -- provider-shaped errors ------------------------------------------

    def _error_payload(self, message: str, code: str, err_type: str) -> dict:
        if self.provider == "anthropic":
            return {"type": "error", "error": {"type": err_type, "message": message}}
        return {"error": {"message": message, "type": err_type, "code": code}}

    def _error_response(self, status: int, message: str, code: str,
                        err_type: str = "security_error") -> Response:
        """A non-stream error in the provider's error JSON shape, which the
        provider SDKs surface as an API error carrying ``message``."""
        return Response(
            content=json.dumps(self._error_payload(message, code, err_type)),
            status_code=status,
            media_type="application/json",
        )

    def _sse_error_event(self, message: str, code: str, err_type: str = "api_error") -> bytes:
        """A final SSE event in the provider's stream error shape."""
        data = json.dumps(self._error_payload(message, code, err_type)).encode()
        if self.provider == "anthropic":
            return b"event: error\ndata: " + data + b"\n\n"
        return b"data: " + data + b"\n\n"

    def create_app(self) -> FastAPI:
        """Create FastAPI application."""
        app = FastAPI(title="SecureVector LLM Proxy")

        @app.get(PROXY_HEALTH_PATH)
        async def health():
            return {"service": PROXY_HEALTH_MARKER, "status": "ok", "traffic": TRAFFIC.snapshot()}

        @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
        async def proxy_all(request: Request, path: str):
            return await _counted(self.handle_request, request)

        @app.get("/")
        async def root():
            return {
                "service": "SecureVector LLM Proxy",
                "target": self.target_url,
                "stats": self.stats,
            }

        return app

    async def cleanup(self):
        """Clean up resources."""
        if self._http_client:
            await self._http_client.aclose()


class MultiProviderProxy:
    """Multi-provider proxy with path-based routing.

    Routes requests based on path prefix:
      /openai/v1/chat/completions → https://api.openai.com/v1/chat/completions
      /anthropic/v1/messages → https://api.anthropic.com/v1/messages
      /ollama/v1/chat/completions → http://localhost:11434/v1/chat/completions

    Usage:
      OPENAI_BASE_URL=http://localhost:8742/openai python app.py
      ANTHROPIC_BASE_URL=http://localhost:8742/anthropic python app.py
    """

    def __init__(
        self,
        securevector_url: str = "http://127.0.0.1:8741",
        block_threats: bool = False,
        verbose: bool = False,
        integration: Optional[str] = None,
    ):
        self.securevector_url = securevector_url
        self.block_threats = block_threats
        self.verbose = verbose
        self.integration = (integration or "proxy").lower()
        self._proxies: dict[str, LLMProxy] = {}

    def get_proxy(self, provider: str) -> LLMProxy:
        """Get or create proxy for a provider."""
        if provider not in self._proxies:
            target_url = LLMProxy.PROVIDERS.get(provider)
            if not target_url:
                raise ValueError(f"Unknown provider: {provider}")

            self._proxies[provider] = LLMProxy(
                target_url=target_url,
                securevector_url=self.securevector_url,
                block_threats=self.block_threats,
                verbose=self.verbose,
                provider=provider,
                skip_url_validation=True,  # Already validated in PROVIDERS
                integration=self.integration,
            )
            if self.verbose:
                print(f"[multi-proxy] Created proxy for {provider} → {target_url}")

        return self._proxies[provider]

    def create_app(self) -> FastAPI:
        """Create FastAPI application with multi-provider routing."""
        app = FastAPI(title="SecureVector Multi-Provider LLM Proxy")

        @app.get(PROXY_HEALTH_PATH)
        async def health():
            return {"service": PROXY_HEALTH_MARKER, "status": "ok", "traffic": TRAFFIC.snapshot()}

        @app.api_route("/{provider}/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
        async def proxy_with_provider(request: Request, provider: str, path: str):
            return await _counted(lambda r: _route(r, provider, path), request)

        async def _route(request: Request, provider: str, path: str):
            """Route request to appropriate provider based on path prefix."""
            # Normalize provider name (lowercase, strip spaces)
            provider = provider.lower().strip()

            if provider not in LLMProxy.PROVIDERS:
                return Response(
                    content=json.dumps({
                        "error": f"Unknown provider: {provider}",
                        "available": list(LLMProxy.PROVIDERS.keys())
                    }),
                    status_code=400,
                    media_type="application/json",
                )

            proxy = self.get_proxy(provider)

            # Normalize path: remove provider prefix, clean up any extra spaces/slashes
            # e.g., "/ollama/v1/models" → "/v1/models"
            new_path = f"/{path}".replace("  ", "/").replace(" /", "/").replace("/ ", "/")
            # Remove double slashes
            while "//" in new_path:
                new_path = new_path.replace("//", "/")

            # Create a new scope with modified path and raw_path
            scope = dict(request.scope)
            scope["path"] = new_path
            scope["raw_path"] = new_path.encode("utf-8")
            if "query_string" not in scope:
                scope["query_string"] = b""
            modified_request = Request(scope, request.receive)

            return await proxy.handle_request(modified_request)

        @app.get("/")
        async def root(request: Request):
            base = str(request.base_url).rstrip("/")
            return {
                "service": "SecureVector Multi-Provider LLM Proxy",
                "providers": list(LLMProxy.PROVIDERS.keys()),
                "usage": {
                    "openai": f"OPENAI_BASE_URL={base}/openai/v1",
                    "anthropic": f"ANTHROPIC_BASE_URL={base}/anthropic",
                    "ollama": f"OPENAI_BASE_URL={base}/ollama/v1",
                },
                "active_proxies": list(self._proxies.keys()),
            }

        return app

    async def cleanup(self):
        """Clean up all proxy resources."""
        for proxy in self._proxies.values():
            await proxy.cleanup()


def print_logo():
    """Print the SecureVector ASCII art logo."""
    logo = r"""
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   ███████╗ ███████╗  ██████╗ ██╗   ██╗ ██████╗  ███████╗          ║
║   ██╔════╝ ██╔════╝ ██╔════╝ ██║   ██║ ██╔══██╗ ██╔════╝          ║
║   ███████╗ █████╗   ██║      ██║   ██║ ██████╔╝ █████╗            ║
║   ╚════██║ ██╔══╝   ██║      ██║   ██║ ██╔══██╗ ██╔══╝            ║
║   ███████║ ███████╗ ╚██████╗ ╚██████╔╝ ██║  ██║ ███████╗          ║
║   ╚══════╝ ╚══════╝  ╚═════╝  ╚═════╝  ╚═╝  ╚═╝ ╚══════╝          ║
║                                                                   ║
║      ██╗   ██╗ ███████╗  ██████╗ ████████╗  ██████╗  ██████╗      ║
║      ██║   ██║ ██╔════╝ ██╔════╝ ╚══██╔══╝ ██╔═══██╗ ██╔══██╗     ║
║      ██║   ██║ █████╗   ██║         ██║    ██║   ██║ ██████╔╝     ║
║      ╚██╗ ██╔╝ ██╔══╝   ██║         ██║    ██║   ██║ ██╔══██╗     ║
║       ╚████╔╝  ███████╗ ╚██████╗    ██║    ╚██████╔╝ ██║  ██║     ║
║        ╚═══╝   ╚══════╝  ╚═════╝    ╚═╝     ╚═════╝  ╚═╝  ╚═╝     ║
║                                                                   ║
║        Security, Observability and Governance for AI Agents       ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
"""
    print(logo)


def build_arg_parser() -> argparse.ArgumentParser:
    """Command line for the standalone proxy. Provider choices come from
    LLMProxy.PROVIDERS, the one provider table."""
    parser = argparse.ArgumentParser(
        description="SecureVector LLM API Proxy - scans all LLM traffic for threats"
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=None,
        help="Proxy listen port (default: auto-detect from web app, fallback 8742)"
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Proxy listen host (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--provider",
        type=str,
        choices=list(LLMProxy.PROVIDERS.keys()),
        default="openai",
        help="LLM provider (default: openai). Ignored if --multi is set."
    )
    parser.add_argument(
        "--multi",
        action="store_true",
        help="Enable multi-provider mode with path-based routing"
    )
    parser.add_argument(
        "--target-url",
        type=str,
        default=None,
        help="Override target LLM API URL (single provider mode only)"
    )
    parser.add_argument(
        "--securevector-url",
        type=str,
        default="http://127.0.0.1:8741",
        help="SecureVector API URL (default: http://127.0.0.1:8741)"
    )
    parser.add_argument(
        "--block",
        action="store_true",
        help="Block detected threats (default: log only)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose logging"
    )
    parser.add_argument(
        "--integration",
        default=None,
        help=(
            "Which agent framework / runtime is using this proxy "
            "(langchain, langgraph, crewai, n8n, ollama, openclaw, …). "
            "Stamped as runtime_kind on every tool_call_audit row so the "
            "Tool Inventory page can attribute tool calls to the harness."
        ),
    )
    return parser


def main():
    logging.basicConfig(level=logging.INFO)
    args = build_arg_parser().parse_args()

    # Auto-detect proxy port and securevector URL from runtime file if not explicitly set
    if args.port is None or args.securevector_url == "http://127.0.0.1:8741":
        try:
            import pathlib
            _runtime = json.loads((pathlib.Path.home() / '.securevector' / 'runtime.json').read_text())
            if args.port is None:
                args.port = _runtime.get('proxy_port', 8742)
            if args.securevector_url == "http://127.0.0.1:8741":
                args.securevector_url = f"http://127.0.0.1:{_runtime.get('web_port', 8741)}"
        except Exception:
            if args.port is None:
                args.port = 8742

    if args.multi:
        # Multi-provider mode with path-based routing
        proxy = MultiProviderProxy(
            securevector_url=args.securevector_url,
            block_threats=args.block,
            verbose=args.verbose,
            integration=args.integration,
        )

        providers = list(LLMProxy.PROVIDERS.keys())
        # Format providers in rows of 6
        provider_lines = []
        for i in range(0, len(providers), 6):
            row = ", ".join(providers[i:i+6])
            provider_lines.append(f"║    {row:<63}║")

        provider_block = "\n".join(provider_lines)
        print_logo()
        print(f"""
╔═══════════════════════════════════════════════════════════════════╗
║            SecureVector Multi-Provider LLM Proxy                  ║
╠═══════════════════════════════════════════════════════════════════╣
║  Listening on:      http://{args.host}:{args.port:<5}                             ║
║  SecureVector:      {args.securevector_url:<30}          ║
║  Block threats:     {str(args.block):<5}                                        ║
╠═══════════════════════════════════════════════════════════════════╣
║  Multi-provider routing enabled!                                  ║
║  All {len(providers)} providers ready — no configuration needed.              ║
║                                                                   ║
║  Usage:                                                           ║
║    base_url="http://{args.host}:{args.port}/{{provider}}/v1"                    ║
║                                                                   ║
║  Examples:                                                        ║
║    http://{args.host}:{args.port}/openai/v1     (OpenAI, LangChain)             ║
║    http://{args.host}:{args.port}/anthropic      (Anthropic/Claude)              ║
║    http://{args.host}:{args.port}/ollama/v1     (Ollama local)                  ║
║    http://{args.host}:{args.port}/groq/v1       (Groq)                          ║
║    http://{args.host}:{args.port}/deepseek/v1   (DeepSeek)                      ║
║                                                                   ║
║  All supported providers:                                         ║
{provider_block}
╚═══════════════════════════════════════════════════════════════════╝
""")
    else:
        # Single provider mode
        target_url = args.target_url
        if target_url:
            try:
                app_port = urlparse(args.securevector_url).port or 8741
                validate_cli_target_url(target_url, app_port)
            except ValueError as e:
                print(f"\n[ERROR] {e}")
                sys.exit(1)
        if not target_url:
            target_url = LLMProxy.PROVIDERS.get(args.provider, "https://api.openai.com")

        # Create proxy with URL validation
        try:
            proxy = LLMProxy(
                target_url=target_url,
                securevector_url=args.securevector_url,
                block_threats=args.block,
                verbose=args.verbose,
                provider=args.provider,
                integration=args.integration,
            )
        except ValueError as e:
            print(f"\n[ERROR] {e}")
            print("\nFor custom URLs, ensure the host is in the allowed list.")
            print("Known LLM providers are automatically allowed.")
            sys.exit(1)

        print_logo()
        print(f"""
╔═══════════════════════════════════════════════════════════════╗
║                 SecureVector LLM Proxy                        ║
╠═══════════════════════════════════════════════════════════════╣
║  Listening on:         http://{args.host}:{args.port:<5}                      ║
║  Forwarding to:        {proxy.target_url[:35]:<35} ║
║  SecureVector:         {args.securevector_url:<25}       ║
║  Block threats:        {str(args.block):<5}                                 ║
╠═══════════════════════════════════════════════════════════════╣
║  Start OpenClaw with:                                         ║
║    OPENAI_BASE_URL=http://{args.host}:{args.port} openclaw gateway          ║
║                                                               ║
║  For Anthropic:                                               ║
║    ANTHROPIC_BASE_URL=http://{args.host}:{args.port} openclaw gateway       ║
╚═══════════════════════════════════════════════════════════════╝
""")

    app = proxy.create_app()

    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    except KeyboardInterrupt:
        print("\n[llm-proxy] Shutting down...")
    finally:
        asyncio.run(proxy.cleanup())


if __name__ == "__main__":
    main()
