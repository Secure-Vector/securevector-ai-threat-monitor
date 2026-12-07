"""
Secret values read from a credential file, for the sequence rules' value
match. When a session reads a credential file, the app reads the same file
once (a regular file, at most 64 KB, off the event loop with a 1 second
limit), keeps only the values that look like credentials, with their
encoded forms, in process memory for that session, and checks later calls
for them. Nothing here is logged or stored; values are dropped when the
session's arming clears and after 12 hours without a call.

A value is kept when its key name looks like a credential, or when the
value itself is high entropy or has a known token shape. Settings (names,
regions, buckets, paths, hosts, emails, ARNs, IDs) are never kept.

Known limits: a value split across two arguments, or encoded inside a
larger string before base64 or hex, is not matched.
"""

from __future__ import annotations

import asyncio
import base64
import configparser
import json
import logging
import os
import re
import stat
import threading
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

MAX_BYTES = 64 * 1024
MIN_LEN = 12
ENTROPY_LEN = 20
IDLE = timedelta(hours=12)
MAX_VALUES = 64          # kept values per session
MAX_FILES = 16           # credential files read per session
MAX_SESSIONS = 2000
READ_TIMEOUT_S = 1.0
MASK = "[secret value]"

# Folders where a lookup can hang or the "file" is not a file.
SKIP_ROOTS = ("/Volumes", "/net", "/mnt", "/media", "/proc", "/dev", "/sys")

# --- which values are kept -------------------------------------------------------------

_CRED_WORDS = ("SECRET", "TOKEN", "KEY", "PASS", "PWD", "AUTH", "PRIVATE", "CREDENTIAL", "DSN",
               "CONNECTION_STRING", "SIGNING", "WEBHOOK", "COOKIE", "SALT")
# Parts of a key name that do not make it a credential.
_NOT_CRED = ("_KEY_ID", "_KEYS_URL", "PUBLIC_KEY", "KEY_PATH", "KEY_FILE", "KEYSPACE", "KEYWORD",
             "AUTH_URL", "AUTH_DOMAIN", "AUTH_HOST", "AUTHOR")
_TOKEN_PREFIXES = ("sk-", "sk_live_", "sk_test_", "rk_live_", "ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
                   "xoxb-", "xoxp-", "xoxa-", "AKIA", "ASIA", "AIza", "ya29.", "glpat-", "npm_", "-----BEGIN")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_EMAIL = re.compile(r"^[^@\s/:]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_DOTTED = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")      # module paths and host names
_WORDS = re.compile(r"^[A-Za-z]+(?:[ _,.:#-]+[A-Za-z]+)*$")


def credential_key(key: str) -> bool:
    k = (key or "").upper()
    for part in _NOT_CRED:
        k = k.replace(part, "")
    return any(w in k for w in _CRED_WORDS)


def _token_shape(v: str) -> bool:
    return v.startswith(_TOKEN_PREFIXES) or bool(_JWT.match(v))


def _high_entropy(v: str) -> bool:
    if len(v) < ENTROPY_LEN or any(c.isspace() for c in v):
        return False
    return any(c.islower() for c in v) and any(c.isupper() for c in v) and any(c.isdigit() for c in v)


def _setting(v: str) -> bool:
    """Shapes that are settings, never secrets: plain words, dotted names
    and host names, paths, emails, ARNs and lists."""
    if _WORDS.match(v) or _EMAIL.match(v) or v.startswith("arn:"):
        return True
    if v.startswith(("/", "~/", "./", "../")) or re.match(r"^[A-Za-z]:\\", v):
        return True
    if _DOTTED.match(v) and not _token_shape(v) and not _high_entropy(v):
        return True
    if "," in v and all(re.fullmatch(r"[\w.:-]+", p.strip()) for p in v.split(",")) and not _high_entropy(v):
        return True
    return False


def keep_value(key: str, value: Any) -> Optional[str]:
    """The part of a value to keep, or None."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if len(v) < MIN_LEN or "\n" in v:
        return None
    cred = credential_key(key)
    if re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
        parts = urllib.parse.urlsplit(v)
        if parts.password:
            return parts.password if len(parts.password) >= MIN_LEN else None
        if cred and parts.username and len(parts.username) >= MIN_LEN:
            return parts.username
        if cred and "WEBHOOK" in key.upper() and len(parts.path or "") >= MIN_LEN:
            return parts.path
        return None
    if _token_shape(v):
        return v
    if _UUID.match(v):
        return v if cred else None
    if _setting(v):
        return None
    if cred or _high_entropy(v):
        return v
    return None


# --- reading files by shape -----------------------------------------------------------------

# The value runs to the end of the line; the caller strips its trailing
# blanks (a lazy value before ``\s*$`` took time growing with the square).
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$")
_NETRC_PAIR = re.compile(r"\b(password|login|account)\s+(\S+)")


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if " #" in v:
        v = v.split(" #", 1)[0].rstrip()
    return v


def _pairs(value: Any, key: str, out: List[Tuple[str, str]], depth: int = 0) -> None:
    if depth > 20:
        return
    if isinstance(value, str):
        out.append((key, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            _pairs(v, str(k), out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _pairs(v, key, out, depth + 1)


def extract_values(text: str, name: str = "") -> List[str]:
    """Credential values from a file's text, by its name and shape."""
    base = os.path.basename(name or "").lower()
    found: List[Tuple[str, str]] = []
    stripped = text.lstrip()
    structured = False
    if base.endswith(".json") or stripped.startswith(("{", "[")):
        try:
            _pairs(json.loads(text), "", found)
            structured = True
        except ValueError:
            pass  # not JSON after all: read by the other parsers or by lines below
    if base.endswith((".yml", ".yaml")):
        try:
            import yaml

            _pairs(yaml.safe_load(text), "", found)
            structured = True
        except Exception:  # noqa: BLE001 - fall back to line parsing below
            pass
    if "netrc" in base:
        found += _NETRC_PAIR.findall(text)
        structured = True
    if not structured and (stripped.startswith("[") or base.endswith((".ini", ".cfg", ".toml"))
                           or base in ("credentials", "config")):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read_string(text)
            for section in parser.sections():
                found += [(k, v) for k, v in parser[section].items() if isinstance(v, str)]
            structured = True
        except configparser.Error:
            pass  # not INI after all: read by lines below
    if not structured:
        for line in text.splitlines():
            if line.lstrip().startswith(("#", ";", "//")):
                continue
            m = _ENV_LINE.match(line)
            if m:
                found.append((m.group(1), _unquote(m.group(2).rstrip())))
    out, seen = [], set()
    for k, v in found:
        kept = keep_value(k, _unquote(v) if isinstance(v, str) else v)
        if kept and kept not in seen:
            seen.add(kept)
            out.append(kept)
    return out[:MAX_VALUES]


# --- reading a file safely -----------------------------------------------------------------------


def _skipped(path: str) -> bool:
    if not isinstance(path, str) or not path or path.startswith(("//", "\\\\")):
        return True
    return any(path == r or path.startswith(r + "/") for r in SKIP_ROOTS)


def read_values(path: str) -> Optional[List[str]]:
    """Values from a credential file, or None when it cannot be read: not a
    regular file (a FIFO, folder or device, also through a link), under a
    mount or system folder, no permission, gone. Reads at most 64 KB. The
    path is resolved first; the resolved path is opened without following
    links and checked again after opening."""
    if _skipped(path):
        return None
    try:
        real = os.path.realpath(path)
        if _skipped(real):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(real, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            raw = os.read(fd, MAX_BYTES)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None
    if len(raw) == MAX_BYTES and b"\n" in raw:
        raw = raw[:raw.rfind(b"\n") + 1]      # never keep a value cut at the limit
    return extract_values(raw.decode("utf-8", "replace"), path)


_timeout_logged = {"done": False}


async def read_values_async(path: str) -> Optional[List[str]]:
    """`read_values` off the event loop with a 1 second limit; None on time out."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(read_values, path), READ_TIMEOUT_S)
    except asyncio.TimeoutError:
        if not _timeout_logged["done"]:
            _timeout_logged["done"] = True
            logger.info("A credential file took too long to read; the value match is off for it.")
        return None
    except Exception:  # noqa: BLE001 - no values
        return None


# --- matching ------------------------------------------------------------------------------------


def variants(value: str) -> Set[str]:
    """The value and the encoded forms a call could carry it in (six at most)."""
    b = value.encode("utf-8")
    out = {
        value,
        base64.b64encode(b).decode().rstrip("="),
        base64.urlsafe_b64encode(b).decode().rstrip("="),
        b.hex(),
        b.hex().upper(),
        urllib.parse.quote(value, safe=""),
    }
    return {v for v in out if len(v) >= MIN_LEN}


class ValueStore:
    """Per-session values in process memory: at most 64 values, least
    recently used sessions dropped past 2,000, and a session dropped after
    12 idle hours."""

    def __init__(self):
        # sid -> (last used, {form: value}, [values in order])
        self.data: "OrderedDict[str, tuple]" = OrderedDict()
        # Read and written from several evaluation threads.
        self._lock = threading.RLock()

    def clear(self) -> None:
        with self._lock:
            self.data.clear()

    def add(self, sid: str, values: Iterable[str], now: datetime) -> None:
        with self._lock:
            self._add(sid, values, now)

    def _add(self, sid: str, values: Iterable[str], now: datetime) -> None:
        _t, forms, kept = self.data.get(sid, (now, {}, []))
        forms, kept = dict(forms), list(kept)
        for v in values:
            if v in kept or len(kept) >= MAX_VALUES:
                continue
            kept.append(v)
            for f in variants(v):
                forms[f] = v
        self.data[sid] = (now, forms, kept)
        self.data.move_to_end(sid)
        while len(self.data) > MAX_SESSIONS:
            self.data.popitem(last=False)

    def values(self, sid: str) -> List[str]:
        with self._lock:
            return self._values(sid)

    def _values(self, sid: str) -> List[str]:
        hit = self.data.get(sid)
        return list(hit[2]) if hit else []

    def touch(self, sid: str, now: datetime) -> None:
        with self._lock:
            self._touch(sid, now)

    def _touch(self, sid: str, now: datetime) -> None:
        hit = self.data.get(sid)
        if hit:
            self.data[sid] = (now, hit[1], hit[2])
            self.data.move_to_end(sid)

    def has(self, sid: Optional[str], now: datetime) -> bool:
        with self._lock:
            return self._has(sid, now)

    def _has(self, sid: Optional[str], now: datetime) -> bool:
        hit = self.data.get(sid) if sid else None
        if not hit:
            return False
        if now - hit[0] >= IDLE:
            self.drop(sid)
            return False
        return bool(hit[1])

    def match(self, sid: Optional[str], text: str, now: datetime) -> bool:
        with self._lock:
            return self._match(sid, text, now)

    def _match(self, sid: Optional[str], text: str, now: datetime) -> bool:
        if not text or not self.has(sid, now):
            return False
        hit = self.data.get(sid)
        return bool(hit) and any(f in text for f in hit[1])

    def mask(self, sid: Optional[str], text: str) -> str:
        """The text with every kept value (any form) replaced by MASK."""
        with self._lock:
            hit = self.data.get(sid) if sid else None
        if not hit or not isinstance(text, str):
            return text
        for f in sorted(hit[1], key=len, reverse=True):
            if f in text:
                text = text.replace(f, MASK)
        return text

    def drop(self, sid: str) -> None:
        with self._lock:
            self.data.pop(sid, None)
