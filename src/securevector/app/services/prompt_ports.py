"""Loopback ports the person named in their own prompt, per session.

"Check the dev server on localhost:3000" makes port 3000 expected for that
session, so a call to it is not recorded as a probe of a loopback port the
agent was not pointed at (sv.egress.loopback_service_probe, log only).

- Ports are read only from the person's prompt scan: outgoing direction,
  classed as the person's text, not tool output. Tool output, model replies
  and agent-written prompts never add a port.
- Only the log-only probe note is affected. The app's own port and its
  control routes are blocked by their own rule whatever is named here.
- Memory only, per session, for PORT_TTL_S; cleared on restart.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from typing import Optional, Set

PORT_TTL_S = 12 * 3600
_MAX_SESSIONS = 2000
_MAX_PORTS = 32

_LOOPBACK_PORT = re.compile(
    r"(?:\blocalhost|\b127(?:\.\d{1,3}){3}|\b0\.0\.0\.0|\[::1\])\s*:\s*(\d{1,5})\b", re.IGNORECASE)

# session id -> {port: time named}
_PORTS: "OrderedDict[str, dict]" = OrderedDict()


# Read and written from several evaluation threads.
_LOCK = threading.RLock()


def _reset() -> None:
    with _LOCK:
        _PORTS.clear()


def ports_in(text: str) -> Set[int]:
    out = set()
    for m in _LOOPBACK_PORT.finditer(text or ""):
        port = int(m.group(1))
        if 0 < port < 65536:
            out.add(port)
    return out


def note_prompt(session_id: Optional[str], text: str, *, direction: str, origin: str,
                tool_output: bool, now: Optional[float] = None) -> None:
    """Remember the loopback ports in a person's prompt for the session."""
    if not session_id or direction != "outgoing" or origin != "person" or tool_output:
        return
    ports = ports_in(text)
    if not ports:
        return
    now = time.time() if now is None else now
    with _LOCK:
        per = _PORTS.setdefault(session_id, {})
        for p in ports:
            if p in per or len(per) < _MAX_PORTS:
                per[p] = now
        _PORTS.move_to_end(session_id)
        while len(_PORTS) > _MAX_SESSIONS:
            _PORTS.popitem(last=False)


def named(session_id: Optional[str], port: Optional[int], now: Optional[float] = None) -> bool:
    """The person named this loopback port in a prompt of this session."""
    if not session_id or not port:
        return False
    with _LOCK:
        at = _PORTS.get(session_id, {}).get(int(port))
    now = time.time() if now is None else now
    return at is not None and now - at < PORT_TTL_S
