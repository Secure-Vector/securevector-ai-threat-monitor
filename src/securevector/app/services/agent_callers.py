"""
Agent process trees seen through plugin hooks.

The caller check in services/decisions.py knows the sessions this app
launched. An agent started in the person's own terminal reaches the app only
through its Guard plugin's hook calls, so every hook call that identifies a
plugin is used to remember that agent's process here: the peer of a hook
connection is the short-lived hook script, and what is remembered is the
long-lived process above it.

Which ancestor is remembered, walking up from the peer:

- the nearest process that is a known agent executable (by name, by the
  program it was started as, or, for node / bun / deno / python, by the
  script it runs; `gh` only as `gh copilot`);
- when none is recognised, the hook's parent and grandparent.

The walk stops, without remembering the process it stopped at, at a terminal
emulator, a multiplexer server, sshd, login, launchd or systemd, a desktop
session process, a login shell or an interactive shell under one of those,
pid 1 or a child of pid 1, and this app's own process or its parent. So the
person's own terminal, shell and browser are never remembered.

Every agent in the chain is remembered, not only the nearest. Entries are
kept in memory only: at most MAX_ROOTS, each with at most
MAX_SESSIONS_PER_ROOT session ids (oldest dropped). When full, a gone
process is dropped first, then the newest short-lived entry older than
YOUNG_S; a live agent that has made hook calls for more than LONG_LIVED_S,
and an entry younger than YOUNG_S, are never dropped. A new entry that finds
no room is not added, and person-checked routes then answer 503 for
UNRECORDABLE_S (never taken as the person). Each expires TTL_SECONDS after
it was last seen; every hook call from a recorded process that still runs
refreshes that. A pid is
stored with its start time where the platform gives one (ps lstart on macOS
and BSD, /proc/<pid>/stat on Linux), so a reused pid is not taken for the
old process. Windows gives no start time here: entries there rely on expiry
and on the pid still being present.

Limits: on Windows the caller lookup is off by default (see
SV_DECISION_PEER_CHECK in services/decisions.py), so nothing is recorded
there and this module adds no protection until the lookup is turned on.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Iterable, NamedTuple, Optional

logger = logging.getLogger(__name__)

MAX_ROOTS = 512
MAX_SESSIONS_PER_ROOT = 64      # oldest dropped first
LONG_LIVED_S = 60.0             # a live agent with hook calls this long is never evicted
YOUNG_S = 120.0                 # an entry this young is never evicted for a newer one
UNRECORDABLE_S = 120.0          # person routes answer 503 this long after a refused registration
TTL_SECONDS = 12 * 3600
_MAX_DEPTH = 64

# Known agent executables (lowercase, without ".exe").
AGENT_NAMES = frozenset({
    "claude", "codex", "cursor", "cursor-agent", "copilot", "gemini", "antigravity",
    "opencode", "openclaw", "hermes", "govrun",
})
# Package folders an interpreter-run agent is started from.
PACKAGE_MARKERS = (
    "/@anthropic-ai/claude-code/", "/@openai/codex/", "/@github/copilot/", "/@google/gemini-cli/",
    "/opencode-ai/", "/node_modules/openclaw/", "/node_modules/opencode/", "/hermes-agent/",
)
INTERPRETERS = frozenset({"node", "nodejs", "bun", "deno", "python", "python3", "pythonw"})
SHELLS = frozenset({"sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "tcsh", "csh", "nu",
                    "pwsh", "powershell", "cmd", "elvish", "xonsh"})
# Terminal emulators, multiplexer servers, remote login and session processes.
STOP_NAMES = frozenset({
    "terminal", "iterm2", "iterm", "alacritty", "kitty", "wezterm", "wezterm-gui", "ghostty", "hyper",
    "warp", "tabby", "rio", "konsole", "gnome-terminal", "gnome-terminal-server", "gnome-terminal-",
    "xterm", "uxterm", "urxvt", "rxvt", "terminator", "tilix", "xfce4-terminal", "lxterminal",
    "mate-terminal", "foot", "st", "kgx", "ptyxis", "contour", "cool-retro-term", "qterminal",
    "windowsterminal", "openconsole", "conhost", "mintty",
    "tmux", "tmux: server", "screen", "zellij", "abduco", "dtach",
    "sshd", "sshd-session", "sshd-auth", "mosh-server", "login", "su", "sudo", "doas",
    "launchd", "systemd", "init", "runit", "s6-svscan",
    "loginwindow", "windowserver", "finder", "dock",
    "gdm", "gdm-session-worker", "gdm-wayland-session", "gdm-x-session", "lightdm", "sddm",
    "gnome-session", "gnome-session-binary", "gnome-shell", "kwin_x11", "kwin_wayland", "plasmashell",
    "ksmserver", "xfce4-session", "cinnamon-session", "mate-session", "xinit", "startx",
    "explorer", "winlogon", "wininit", "services", "svchost", "userinit", "sihost",
})


class Proc(NamedTuple):
    pid: int
    ppid: int
    name: str
    start: Optional[str]
    args: Optional[str]
    pgid: Optional[int] = None
    sid: Optional[int] = None
    exe: Optional[str] = None       # executable path from the OS, when known


def _now() -> float:
    return time.monotonic()


def _norm(name: Optional[str]) -> str:
    n = str(name or "").strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    return n[:-4] if n.endswith(".exe") else n


def _argv(proc: Proc) -> list:
    return str(proc.args or "").split()


_BUNDLE_RE = re.compile(r"\.app/Contents/", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"^(.+?\.(?:js|mjs|cjs|ts|mts|py|pyz))(?=\s|$)", re.IGNORECASE)
_INLINE_FLAGS = frozenset({"-c", "-e", "-p", "--eval", "--print", "-"})


def _in_bundle(path: Optional[str]) -> bool:
    """A macOS app bundle (an editor, a desktop app or one of its helpers):
    these host terminals and are never the agent themselves."""
    return bool(path) and bool(_BUNDLE_RE.search(str(path).replace("\\", "/")))


def _rest_after_program(proc: Proc) -> tuple:
    """(program word, the rest of the command line). The command line has
    no word boundaries: when it starts with the executable path the OS
    reports, that whole path is the program word (spaces included);
    otherwise the first space-separated word is."""
    args = str(proc.args or "").strip()
    if proc.exe and args.startswith(proc.exe):
        return proc.exe, args[len(proc.exe):].strip()
    word, _, rest = args.partition(" ")
    return word, rest.strip()


def _script_of(rest: str) -> tuple:
    """(script path, module) an interpreter runs, from the rest of its
    command line: flags are skipped; inline code (-c, -e) has neither; a
    script path may contain spaces when it ends in a script extension."""
    words = list(re.finditer(r"\S+", rest))
    i = 0
    while i < len(words) and words[i].group(0).startswith("-"):
        w = words[i].group(0)
        if w in _INLINE_FLAGS:
            return None, None
        if w == "-m" and i + 1 < len(words):
            return None, words[i + 1].group(0)
        i += 1
    if i >= len(words):
        return None, None
    m = _SCRIPT_RE.match(rest[words[i].start():])
    return (m.group(1) if m else words[i].group(0)), None


def _agent_by(proc: Proc, editors_too: bool) -> bool:
    exe = proc.exe or None
    if _in_bundle(exe):
        return False
    program, rest = _rest_after_program(proc)
    if _in_bundle(program):
        return False
    name = _norm(exe) if exe else _norm(proc.name)
    if not editors_too and name == "cursor":
        return False          # the Cursor editor; its agent CLI is cursor-agent
    # The program word counts only as a bare name (`exec -a claude`): a
    # path is the OS executable's business, never split from a longer one.
    bare = _norm(program) if program and "/" not in program and "\\" not in program else ""
    if not editors_too and bare == "cursor":
        bare = ""
    if name in AGENT_NAMES or bare in AGENT_NAMES:
        return True
    if name == "gh" or bare == "gh":
        rest_words = [a for a in rest.split() if not a.startswith("-")]
        return bool(rest_words) and rest_words[0] == "copilot"
    prog_base = _norm(program)
    if name in INTERPRETERS or name.startswith("python") or prog_base in INTERPRETERS \
            or prog_base.startswith("python"):
        script, module = _script_of(rest)
        if module:
            return module.split(".", 1)[0].lower() in AGENT_NAMES
        if script:
            base = _norm(script)
            stem = base.rsplit(".", 1)[0] if "." in base else base
            return stem in AGENT_NAMES or any(m in script.replace("\\", "/") for m in PACKAGE_MARKERS)
    return False


def is_agent(proc: Proc) -> bool:
    """A known agent: by the executable name the OS reports, by the bare
    program name it was started as (``exec -a claude``), or, for node, bun,
    deno and python, by the script (or module) it runs; ``gh`` only as ``gh
    copilot``. App bundles (editors, desktop apps, their helpers) never."""
    return _agent_by(proc, editors_too=True)


def is_harness(proc: Proc) -> bool:
    """An agent harness, for the check-time barrier: ``is_agent`` without
    the bare ``cursor`` name, which is also the Cursor editor a person works
    in (its agent CLI is ``cursor-agent``). Editors, terminals and desktop
    apps that host a terminal are not agents; an agent CLI running in their
    terminal is, through its own process. The executable path is read from
    the OS (``exe_path``) when the table did not carry it."""
    if proc.exe is None:
        exe = exe_path(proc.pid)
        if exe:
            proc = proc._replace(exe=exe)
    return _agent_by(proc, editors_too=False)


def exe_path(pid: int) -> Optional[str]:
    """The executable path the OS reports for a process (proc_pidpath on
    macOS, /proc/<pid>/exe on Linux), or None."""
    try:
        pid = int(pid)
        if pid <= 0:
            return None
        if sys.platform.startswith("linux"):
            return os.readlink(f"/proc/{pid}/exe")
        if sys.platform == "darwin":
            import ctypes

            lib = _libproc()
            if lib is None:
                return None
            buf = ctypes.create_string_buffer(4096)
            n = lib.proc_pidpath(pid, buf, 4096)
            return buf.value.decode("utf-8", "replace") if n > 0 else None
    except Exception:  # noqa: BLE001
        return None
    return None


def harness_above(pids: Iterable[int], table: dict, app_pids: Optional[set] = None) -> bool:
    """True when one of ``pids`` or any of its ancestors is a known agent
    harness (by name, by the program it was started as, or as the script an
    interpreter runs). The walk ends at this app's own process, so the app's
    window is not counted even when the app itself runs under an agent."""
    app_pids = {os.getpid()} if app_pids is None else app_pids
    for peer in pids or ():
        cur = table.get(int(peer)) if peer else None
        for _ in range(_MAX_DEPTH):
            if cur is None or cur.pid <= 1 or cur.pid in app_pids:
                break
            if is_harness(cur):
                return True
            cur = table.get(cur.ppid)
    return False


_libproc_handle: list = []


def _libproc() -> Any:
    if not _libproc_handle:
        try:
            import ctypes

            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p,
                                         ctypes.c_int]
            lib.proc_pidinfo.restype = ctypes.c_int
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int
            _libproc_handle.append(lib)
        except Exception:  # noqa: BLE001
            _libproc_handle.append(None)
    return _libproc_handle[0]


_BSDINFO_SIZE = 136                 # struct proc_bsdinfo
_PROC_PIDTBSDINFO = 3


def _stamp(pid: int) -> Optional[tuple]:
    """A cheap identity for a running process: its start time, read without
    starting a program (proc_pidinfo on macOS, /proc/<pid>/stat on Linux).
    None when the process is gone or the platform gives none (Windows)."""
    try:
        pid = int(pid)
        if pid <= 0:
            return None
        if sys.platform.startswith("linux"):
            with open(f"/proc/{pid}/stat", "rb") as fh:
                data = fh.read()
            return ("l", data[data.rindex(b")") + 2:].split()[19])
        if sys.platform == "darwin":
            import ctypes
            import struct

            lib = _libproc()
            if lib is None:
                return None
            buf = ctypes.create_string_buffer(_BSDINFO_SIZE)
            if lib.proc_pidinfo(pid, _PROC_PIDTBSDINFO, 0, buf, _BSDINFO_SIZE) != _BSDINFO_SIZE:
                return None
            if struct.unpack_from("<I", buf, 12)[0] != pid:
                return None
            return ("d",) + struct.unpack_from("<QQ", buf, 120)
    except Exception:  # noqa: BLE001
        return None
    return None


def _app_pids() -> set:
    out = {os.getpid()}
    try:
        out.add(os.getppid())
    except Exception:  # noqa: BLE001
        pass
    return out


def _is_stop(proc: Proc, table: dict, app_pids: set) -> bool:
    if proc.pid <= 1 or proc.ppid in (0, 1) or proc.pid in app_pids:
        return True
    name = _norm(proc.name)
    if name in STOP_NAMES or name.startswith("tmux") or name.startswith("gnome-terminal"):
        return True
    argv = _argv(proc)
    if name.startswith("-") or (argv and argv[0].startswith("-")):
        return True  # a login shell
    if name in SHELLS or name.lstrip("-") in SHELLS:
        parent = table.get(proc.ppid)
        if parent is None or _norm(parent.name) in STOP_NAMES or parent.pid in app_pids:
            return True  # the person's interactive shell
    return False


def roots_for(peer_pids: Iterable[int], table: dict, app_pids: Optional[set] = None) -> set:
    """(pid, start) pairs to remember for a hook connection held by
    `peer_pids`, from a process table {pid: Proc}."""
    app_pids = _app_pids() if app_pids is None else app_pids
    out: set = set()
    for peer in peer_pids or ():
        chain = []
        cur = table.get(int(peer)) if peer else None
        for _ in range(_MAX_DEPTH):
            if cur is None or _is_stop(cur, table, app_pids):
                break
            chain.append(cur)
            cur = table.get(cur.ppid)
        # Every agent in the chain, not only the nearest: a short-lived
        # child started as an agent (`exec -a claude`) must not stand in for
        # the long-lived agent above it.
        agents = [p for p in chain if is_agent(p)]
        if agents:
            out.update((p.pid, p.start) for p in agents)
        else:
            out.update((p.pid, p.start) for p in chain[1:3])
    return out


# --- process tables per platform ---------------------------------------------------------


def _ps_snapshot(cmdlines: bool = True) -> Optional[dict]:
    """macOS and BSD: one ps for pid, parent, start time and name, one for
    the command lines (unless ``cmdlines`` is False); both run at once."""
    from securevector.app.utils.system_tools import system_tool

    ps = system_tool("ps")  # never from PATH
    if not ps:
        return None
    b = None
    try:
        a = subprocess.Popen([ps, "-A", "-o", "pid=,ppid=,pgid=,lstart=,ucomm="], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True)
        if cmdlines:
            b = subprocess.Popen([ps, "-A", "-ww", "-o", "pid=,args="], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True)
        out_a, _ = a.communicate(timeout=2)
        out_b = b.communicate(timeout=2)[0] if b is not None else ""
    except Exception:  # noqa: BLE001
        for p in locals().get("a"), b:
            try:
                if p is not None:
                    p.kill()
            except Exception:  # noqa: BLE001
                pass
        return None
    args: dict = {}
    for line in out_b.splitlines():
        parts = line.strip().split(None, 1)
        if parts and parts[0].isdigit():
            args[int(parts[0])] = parts[1] if len(parts) > 1 else ""
    table: dict = {}
    for line in out_a.splitlines():
        parts = line.strip().split(None, 8)
        if len(parts) < 9 or not parts[0].isdigit() or not parts[1].isdigit() or not parts[2].isdigit():
            continue
        pid = int(parts[0])
        table[pid] = Proc(pid, int(parts[1]), parts[8].strip(), " ".join(parts[3:8]), args.get(pid),
                          int(parts[2]), None)
    return table or None


def _proc_snapshot(cmdlines: bool = True) -> Optional[dict]:
    """Linux: /proc/<pid>/stat (name, parent, start ticks) and cmdline
    (unless ``cmdlines`` is False)."""
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    table: dict = {}
    for n in names:
        if not n.isdigit():
            continue
        try:
            with open(f"/proc/{n}/stat", encoding="utf-8", errors="replace") as fh:
                stat = fh.read()
            comm = stat[stat.index("(") + 1: stat.rindex(")")]
            rest = stat[stat.rindex(")") + 2:].split()
            ppid, start, pgid, sid = int(rest[1]), rest[19], int(rest[2]), int(rest[3])
        except (OSError, ValueError, IndexError):
            continue
        cmd = None
        try:
            if cmdlines:
                with open(f"/proc/{n}/cmdline", "rb") as fh:
                    cmd = fh.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            cmd = None
        table[int(n)] = Proc(int(n), ppid, comm, start, cmd, pgid, sid)
    return table or None


def _win_snapshot() -> Optional[dict]:
    from securevector.app.services import decisions

    entries = decisions._win_process_entries()
    if not entries:
        return None
    return {pid: Proc(pid, ppid, exe, None, None) for pid, (ppid, exe) in entries.items()}


def snapshot() -> Optional[dict]:
    """{pid: Proc} for every process, or None when it cannot be read."""
    try:
        if sys.platform == "win32":
            return _win_snapshot()
        if sys.platform.startswith("linux"):
            return _proc_snapshot()
        return _ps_snapshot()
    except Exception:  # noqa: BLE001
        logger.debug("process table unreadable", exc_info=True)
        return None


def light_snapshot() -> Optional[dict]:
    """{pid: Proc} without command lines (``args`` None): what a hook call
    records with. One ps (macOS, BSD) or /proc/<pid>/stat reads (Linux);
    the command lines are read only when a person-checked route is asked."""
    try:
        if sys.platform == "win32":
            return _win_snapshot()
        if sys.platform.startswith("linux"):
            return _proc_snapshot(cmdlines=False)
        return _ps_snapshot(cmdlines=False)
    except Exception:  # noqa: BLE001
        logger.debug("process table unreadable", exc_info=True)
        return None


# --- process groups and sessions --------------------------------------------------------


def group_ids(pid: int) -> tuple:
    """(process group id, session id) of a process, or (None, None) where
    the platform does not give them."""
    out = []
    for getter in (getattr(os, "getpgid", None), getattr(os, "getsid", None)):
        try:
            out.append(int(getter(int(pid))) if getter else None)
        except (OSError, ValueError, TypeError):
            out.append(None)
    return tuple(out)


def _descends_from(pid: int, root: int, table: dict) -> bool:
    """True when `pid` is `root` or below it in the process table."""
    cur = table.get(pid)
    for _ in range(_MAX_DEPTH):
        if cur is None or cur.pid <= 1:
            return False
        if cur.pid == root:
            return True
        cur = table.get(cur.ppid)
    return False


def _owned_groups(root: int, table: dict) -> tuple:
    """Process group and session ids the agent created: the root's own group
    or session when its leader is the root or a descendant of it, and the
    groups led by its descendants as seen in this table. A group or session
    whose leader is an ancestor of the root (a terminal's login shell, an
    IDE) or unrelated is not used, so other programs in it are not counted.
    Groups a descendant creates after this lookup are not known until the
    next lookup."""
    skip = _app_group_ids()
    proc = table.get(root)
    pg, sid = group_ids(root)
    if proc is not None:
        pg = proc.pgid or pg
        sid = proc.sid or sid
    pgids, sids = set(), set()
    for gid, bucket in ((pg, pgids), (sid, sids)):
        if gid and gid > 1 and gid not in skip and _descends_from(gid, root, table):
            bucket.add(gid)
    for p in table.values():
        if p.pgid and p.pgid == p.pid and p.pid > 1 and p.pid not in skip and _descends_from(p.pid, root, table):
            pgids.add(p.pid)
    return frozenset(pgids), frozenset(sids)


def _app_group_ids() -> set:
    """This app's own process group and session: never used to match a
    caller, so the app's own window is never counted."""
    pg, sid = group_ids(os.getpid())
    return {x for x in (pg, sid) if x}


# --- the registry ------------------------------------------------------------------------

_lock = threading.Lock()
# pid -> {"start", "seen", "sessions": set, "harnesses": set}
_roots: "OrderedDict[int, dict]" = OrderedDict()


_unrecordable: dict = {"until": 0.0}


def note_refused_registration() -> None:
    """A hook caller could not be recorded (the table is full): for a short
    while, person-checked routes cannot rule out an unrecorded agent."""
    _unrecordable["until"] = _now() + UNRECORDABLE_S


def unrecordable() -> bool:
    """True while an agent may run that could not be recorded."""
    return _now() < _unrecordable["until"]


def reset() -> None:
    with _lock:
        _roots.clear()
    _unrecordable["until"] = 0.0
    _live.clear()
    _no_peer.clear()
    _seen_sessions.clear()
    _attempted.clear()
    _inflight.clear()
    _breaker.update(slow=0, until=0.0, logged=False)
    _new_lookups.clear()


def _expire_locked(now: float) -> None:
    for pid in [p for p, e in _roots.items() if now - e["seen"] > TTL_SECONDS]:
        del _roots[pid]


def note_hook_caller(pids: Iterable[int], harness: Optional[str], session_id: Optional[str],
                     table: Optional[dict] = None) -> set:
    """Remember the agent process above a hook connection held by `pids`.
    Returns the pids remembered."""
    pids = {int(p) for p in (pids or ()) if p}
    if not pids:
        return set()
    if table is None:
        table = snapshot()
    if not table:
        return set()
    found = roots_for(pids, table)
    if not found:
        return set()
    now = _now()
    with _lock:
        _expire_locked(now)
        kept = set()
        for pid, start in found:
            entry = _roots.get(pid)
            if entry is None or entry["start"] != start:
                if pid not in _roots and len(_roots) >= MAX_ROOTS and not _evict_one_locked(table, now):
                    # Full of agents that may not be dropped: not added, and
                    # person-checked routes answer 503 for a while.
                    _unrecordable["until"] = now + UNRECORDABLE_S
                    continue
                entry = {"start": start, "seen": now, "first": now, "sessions": OrderedDict(),
                         "harnesses": set()}
                _roots[pid] = entry
            entry["seen"] = now
            # Groups seen now are kept: a job led by a descendant that is
            # re-parented later still counts. More are read at check time.
            old = entry.get("groups") or (frozenset(), frozenset())
            new = _owned_groups(pid, table)
            entry["groups"] = (old[0] | new[0], old[1] | new[1])
            if session_id:
                sessions = entry["sessions"]
                sessions[str(session_id)] = None
                sessions.move_to_end(str(session_id))
                while len(sessions) > MAX_SESSIONS_PER_ROOT:
                    sessions.popitem(last=False)
            if harness and len(entry["harnesses"]) < 16:
                entry["harnesses"].add(str(harness))
            _roots.move_to_end(pid)
            kept.add(pid)
    return kept


def _evict_one_locked(table: Optional[dict], now: float) -> bool:
    """Make room for one entry. First a process that is gone (or a reused
    pid), then the newest short-lived entry older than YOUNG_S. A live agent
    that has made hook calls for more than LONG_LIVED_S is never evicted, nor
    is an entry younger than YOUNG_S (a flood of new entries cannot push out
    an agent that just registered); when only those remain, nothing is and
    the new entry is not added (memory stays bounded by MAX_ROOTS)."""
    def alive(pid, entry):
        if table is None:
            return True
        cur = table.get(pid)
        return cur is not None and (entry["start"] is None or cur.start is None or cur.start == entry["start"])

    for pid, entry in _roots.items():
        if not alive(pid, entry):
            del _roots[pid]
            return True
    short = [pid for pid, e in _roots.items()
             if e["seen"] - e.get("first", e["seen"]) < LONG_LIVED_S
             and now - e.get("first", e["seen"]) >= YOUNG_S]
    if short:
        newest = max(short, key=lambda p: _roots[p].get("first", 0.0))
        del _roots[newest]
        return True
    return False


def has_entries() -> bool:
    with _lock:
        _expire_locked(_now())
        return bool(_roots)


def agent_roots(table: Optional[dict] = None,
                snapshot: Optional[Callable[[], Optional[dict]]] = None) -> set:
    """Remembered agent pids that still run as the same process. When the
    process table cannot be read, every unexpired pid is returned."""
    with _lock:
        _expire_locked(_now())
        entries = {pid: e["start"] for pid, e in _roots.items()}
    if not entries:
        return set()
    if table is None:
        table = (snapshot or globals()["snapshot"])()
    if table is None:
        return set(entries)
    out = set()
    for pid, start in entries.items():
        cur = table.get(pid)
        if cur is None:
            continue
        if start is not None and cur.start is not None and cur.start != start:
            continue
        out.add(pid)
    return out


def agent_groups(pids: Iterable[int], table: Optional[dict] = None) -> tuple:
    """(process group ids, session ids) the given remembered pids own: those
    seen when their hook calls were recorded, plus those read from ``table``
    (a fresh process table when None) at the time of the check. A caller sharing one of them
    is counted as the agent's even when its parent chain no longer reaches it
    (a job sent to the background, nohup, disown). A process that starts a
    new session has neither, and is matched only through its parent chain."""
    pgids, sids = set(), set()
    with _lock:
        live = [int(p) for p in pids or () if int(p) in _roots]
        for pid in live:
            entry_pgids, entry_sids = _roots[pid].get("groups") or ((), ())
            pgids.update(entry_pgids)
            sids.update(entry_sids)
    if not live:
        return pgids, sids
    if table is None:
        table = snapshot() or {}
    for pid in live:
        entry_pgids, entry_sids = _owned_groups(pid, table)
        pgids.update(entry_pgids)
        sids.update(entry_sids)
    return pgids, sids


def forget(session_id: Optional[str]) -> None:
    """Drop what was remembered for one session (its roots that no other
    session shares)."""
    if not session_id:
        return
    sid = str(session_id)
    with _lock:
        for pid in list(_roots):
            sessions = _roots[pid]["sessions"]
            if sid in sessions:
                sessions.pop(sid, None)
                if not sessions:
                    del _roots[pid]
    _seen_sessions.pop(sid, None)
    for key in [k for k in _live if k.split("|", 1)[-1] == sid]:
        _live.pop(key, None)


# --- recording from hook requests -------------------------------------------------------

SLOW_LOOKUP_S = 0.5
SLOW_RUN = 5                # this many slow lookups in a row pause recording
PAUSE_S = 120
RECHECK_S = 60.0            # no longer used to skip lookups (a live recorded process does); kept for callers
FIRST_WAIT_S = 0.3          # a hook call with no live recorded process waits this long for its lookup
# Recording is cheap (the connection's peer and a process table without
# command lines) and never skipped for a new session: a cap let made-up
# session ids crowd a real session out. Lookups run a few at a time; the
# rest wait for their turn rather than being dropped.
LOOKUPS_AT_ONCE = 4

NO_PEER_S = 10.0            # a session whose lookup found no outside peer is not asked again this long
_no_peer: dict = {}         # "harness|session" -> time a lookup found no peer process
_seen_sessions: dict = {}   # "harness|session" -> last successful lookup time
_inflight: set = set()
_breaker: dict = {"slow": 0, "until": 0.0, "logged": False}
_new_lookups: list = []     # kept for reset(); no longer a cap
_lookup_slots = threading.BoundedSemaphore(LOOKUPS_AT_ONCE)
_attempted: dict = {}       # sessions whose first call already waited for a lookup (insertion order)
_tasks: set = set()


def _key(harness: Optional[str], session_id: Optional[str]) -> str:
    return f"{harness or ''}|{session_id or ''}"


def _lookup_and_note(host: str, port: int, server_port: Optional[int], harness: Optional[str],
                     session_id: Optional[str]) -> set:
    from securevector.app.services import decisions

    key = _key(harness, session_id)
    _lookup_slots.acquire()
    try:
        t0 = time.perf_counter()
        pids = decisions.peer_pids(host, port, server_port)
        took = time.perf_counter() - t0
        if took > SLOW_LOOKUP_S:
            _breaker["slow"] += 1
            if _breaker["slow"] >= SLOW_RUN:
                _breaker["until"] = _now() + PAUSE_S
                _breaker["slow"] = 0
                if not _breaker["logged"]:
                    _breaker["logged"] = True
                    logger.warning("Hook caller lookups are slow; recording paused for %d s.", int(PAUSE_S))
        else:
            _breaker["slow"] = 0
        if not pids:
            # No process outside this app holds the connection (an in-process
            # call) or the platform cannot tell: not asked again for a few
            # seconds. Only for a session id; calls without one share a key.
            if session_id:
                _no_peer[key] = _now()
                while len(_no_peer) > 4 * MAX_ROOTS:
                    _no_peer.pop(next(iter(_no_peer)))
            return set()
        _no_peer.pop(key, None)
        table = light_snapshot()
        found = note_hook_caller(pids, harness, session_id, table=table)
        if not found:
            return set()
        if session_id:
            _remember_live(key, found, table)
        _seen_sessions[key] = _now()
        if len(_seen_sessions) > 4 * MAX_ROOTS:
            for k in list(_seen_sessions)[: len(_seen_sessions) - 2 * MAX_ROOTS]:
                _seen_sessions.pop(k, None)
        return found
    except Exception:  # noqa: BLE001 - recording never affects a hook
        logger.debug("hook caller lookup failed", exc_info=True)
        return set()
    finally:
        _lookup_slots.release()
        _inflight.discard(key)


_live: "OrderedDict[str, dict]" = OrderedDict()   # "harness|session" -> {pid: start stamp}


def _remember_live(key: str, pids: Iterable[int], table: Optional[dict] = None) -> None:
    """Keep the recorded pids of a session with their start stamps, so its
    next hook calls can tell, without a lookup, that the same process asks."""
    stamps = {}
    for pid in pids:
        st = _stamp(pid)
        if st is not None:
            stamps[int(pid)] = st
    if not stamps:
        return
    _live[key] = stamps
    _live.move_to_end(key)
    while len(_live) > 4 * MAX_ROOTS:
        _live.popitem(last=False)


def _touch_live(key: str) -> bool:
    """True when a process recorded for this session still runs (same pid,
    same start time) and is still in the table; its last-seen time is then
    refreshed. A gone, restarted, evicted or expired one is False, and the
    caller is looked up again."""
    stamps = _live.get(key)
    if not stamps:
        return False
    now = _now()
    with _lock:
        _expire_locked(now)
        live = [pid for pid, st in stamps.items() if pid in _roots and _stamp(pid) == st]
        for pid in live:
            _roots[pid]["seen"] = now
    if not live:
        _live.pop(key, None)
        return False
    return True


def observe(request: Any, harness: Optional[str], session_id: Optional[str]) -> Optional[Any]:
    """Called by hook routes. Never raises and never waits: the lookup runs
    in a worker thread (``observe_first`` waits for it while the hook's
    connection is open). A session whose recorded process still runs is not
    looked up again; its last-seen time is refreshed instead. A call with no
    session id is always looked up. Returns the scheduled future, or None
    when nothing was scheduled."""
    try:
        from securevector.app.services import decisions

        if not harness or not decisions.peer_check_enabled():
            return None
        key = _key(harness, session_id)
        if session_id and _touch_live(key):
            return None
        now = _now()
        if session_id and now - _no_peer.get(key, -1e18) < NO_PEER_S:
            return None
        if now < _breaker["until"]:
            return None
        client = getattr(request, "client", None)
        host, port = getattr(client, "host", None), getattr(client, "port", None)
        if not host or not port or not decisions._is_local_peer(request, str(host)):
            return None
        url = getattr(request, "url", None)
        server_port = getattr(url, "port", None)
        import asyncio

        loop = asyncio.get_running_loop()
        _inflight.add(key)
        fut = loop.run_in_executor(None, _lookup_and_note, str(host), int(port),
                                   int(server_port) if server_port else None, harness, session_id)
        _tasks.add(fut)
        fut.add_done_callback(_tasks.discard)
        return fut
    except Exception:  # noqa: BLE001
        logger.debug("hook caller recording skipped", exc_info=True)
        return None


async def observe_first(request: Any, harness: Optional[str], session_id: Optional[str],
                        wait_s: float) -> None:
    """``observe``, and wait for the lookup (at most ``wait_s``) before the
    route answers whenever one runs. The lookup finds the caller only while
    its connection is open, and a hook closes the connection once it has its
    answer, so a lookup left to the background after the answer finds
    nothing. A lookup runs when the session has no live recorded process (a
    first call, a restarted or resumed process reusing the session id, an
    expired or evicted entry) and on every call without a session id; a
    session whose recorded process still runs answers with no lookup.
    Never raises."""
    try:
        fut = observe(request, harness, session_id)
        if fut is None or wait_s <= 0:
            return
        import asyncio

        await asyncio.wait_for(asyncio.shield(fut), wait_s)
    except Exception:  # noqa: BLE001 - recording never affects a hook (timeout included)
        return


def harness_from_source(source: Optional[str]) -> Optional[str]:
    """`claude-code-plugin` -> `claude-code`; None for anything else."""
    s = str(source or "").strip().lower()
    if s.endswith("-plugin") and 1 < len(s) <= 64:
        return s[: -len("-plugin")]
    return None
