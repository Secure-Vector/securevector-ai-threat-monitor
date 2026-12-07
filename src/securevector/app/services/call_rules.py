"""
Two named call-time rules, decided from the order of a session's calls:

- "Credential, then network" (`cred_then_net`): once a session has READ a
  credential (a file tool read, a shell command whose parsed facts read a
  credential location, or a credential variable printed), a later call
  that sends data is held for approval. A credential file in the user's
  home (or an env file outside the working folder) arms it for any send; a
  project env file in the working folder arms it only for a send that
  could carry its content (see `_project_send`).
- "Outside content, then credential or network" (`outside_then_reach`):
  once the after-call scan flagged a tool result as an incoming detection
  (a web fetch or search, an MCP tool, or an injection found in a file
  read), the session's next credential read, send to a new destination,
  or run of downloaded code is held for approval.

Both stand on their own: they never read the drift score or the rung
ladder. Arming and clearing:

- Home-level credential reads (a file under the home folder, a printed
  credential, a keychain reveal) stay armed until the session ends, a
  person approves the held call, or a person marks it "Not needed". No
  call-count or time expiry, except that a session with no app task
  binding (a terminal session) also ends its home-level arming after 12
  hours without a call from that session id.
- Project-level env-file reads and the outside rule keep a 30 minute window.
- Arming happens at the evaluate call (the full input, before the call
  runs) when that call is allowed. An after-call row only cancels it, when
  the row reports the call was blocked by something else (never for a
  home-level arming of an app-launched session). A call that was held or
  stopped never arms. The after-call row also arms on its own preview.
- For a session bound to an app-launched task, state changes (arming,
  hosts seen) are accepted only from calls that carry that task's hook
  token. The token is in the agent's environment, so no row over HTTP
  lifts home-level arming: a session-end row (any session) clears
  project-level arming and the outside rule only. Home-level arming ends
  by an approval, "Not needed", the app seeing the task exit, or, for a
  session with no task binding, 12 hours without a call.

The mode is the agent tool's automatic actions
mode (response rungs). Until the person chooses one, the credential rule
runs On for home-level and test mode for project-level (CRED_DEFAULT_MODE).
Off (no mode row, or a stored "off") records nothing,
test mode records what would have been held (one event per arming), On
holds a verified session's call (one call-bound request per call, the same
queue the action rules use). A session started in a normal terminal (no
task bound to its id) files an exact-call request from the terminal pool
(see terminal_holds); an unverified claim of a bound session records one
event per arming. The database stores timestamps, counts and rule ids
only, never a path, a host or argument text; the hosts a session used, the
env-file copies it made and the secret values read for the value match
(see credential_values) are kept in process memory only.

Limits:

- After a project env file read with values kept, a send that uses a
  credential variable by name (the shell fills in the value) is treated as
  the tool using its own credential and is not held.
- Two calls the agent issues together can both pass before the first
  one's arming is recorded (see `check_network_detail`).
"""

from __future__ import annotations

import json
import logging
import os
import posixpath
import re
import sys
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, List, Mapping, Optional, Tuple

from securevector.app.services import credential_paths as _cp
from securevector.app.services import credential_values as _cv
from securevector.app.services import response_rungs as rr
from securevector.app.services import tool_inputs as _ti

logger = logging.getLogger(__name__)

TOOL_ID = "sv.call_rule"

RULE_CRED_NET = "cred_then_net"
RULE_OUTSIDE = "outside_then_reach"
RULE_IDS = (RULE_CRED_NET, RULE_OUTSIDE)

RULE_NAMES = {
    RULE_CRED_NET: "Credential, then network",
    RULE_OUTSIDE: "Outside content, then credential or network",
}
# The plain sentence a session's Why shows first.
RULE_WHY = {
    RULE_CRED_NET: "Read a credential file, then made a network call",
    RULE_OUTSIDE: "Read outside content, then reached for a credential or the network",
}
HOLD_NETWORK = {
    RULE_CRED_NET: ("Held: this session read a credential file, then made a network call. "
                    "The person can approve it in SecureVector under Approvals."),
    RULE_OUTSIDE: ("Held: this session read outside content, then made a network call. "
                   "The person can approve it in SecureVector under Approvals."),
}
# The hold's reason when no approval request could be filed.
HOLD_NOT_FILED = {
    RULE_CRED_NET: "This session read a credential file, then made a network call. No request was filed.",
    RULE_OUTSIDE: "This session read outside content, then made a network call. No request was filed.",
}
HOLD_CREDENTIAL = ("Held: this session read outside content, then reached for a credential. "
                   "Approve it in Approvals to continue.")

MODE_OFF = "off"

LEVEL_PROJECT = "project"
LEVEL_HOME = "home"
_LEVEL_RANK = {None: 0, LEVEL_PROJECT: 1, LEVEL_HOME: 2}

# Project-level and outside-content arming last this long. Home-level
# arming has no time limit (see the module notes).
ARM_MINUTES = 30
# A session with no task binding: home-level arming ends after this long
# without a call from that session id.
UNBOUND_IDLE_HOURS = 12
# An after-call row reporting that a call was blocked cancels the arming
# that call made, within this window.
CANCEL_WINDOW = timedelta(minutes=2)
# An after-call row for a call recorded as held or stopped within this
# window means the call ran: the hook timed out and allowed it.
RAN_MATCH = timedelta(minutes=2)
RAN_REASON = "May have run. The agent received no decision in time."
UNFLAGGED_NOTE = "would have held: not flagged by scan"


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --- credential locations ----------------------------------------------------------

# Home-level credential files (shared with the action rules).
HOME_CREDENTIAL_FILES = _cp.HOME_CREDENTIAL_FILES
PRIVATE_KEY_PATTERNS = _cp.PRIVATE_KEY_PATTERNS
is_key_use = _cp.is_key_use

# Project secret files, matched by name. Inside the working folder they
# arm the narrow project rule; anywhere else they count as home-level.
PROJECT_ENV_FILES = frozenset({
    ".env", ".envrc", ".npmrc", ".pypirc", "credentials.json", "secrets.json", "secrets.yml", "secrets.yaml",
})
# `.env.<part>` names that are templates, not secrets.
_ENV_TEMPLATES = frozenset({"example", "sample", "template", "dist", "defaults"})
# Key files by name only (the content is never opened to decide).
_KEY_FILE = re.compile(r"^(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|.+-key\.pem|.+\.key|service-account.*\.json)$")
# A file under one of these folders is a fixture or an example, not a secret.
_EXAMPLE_FOLDERS = frozenset({
    "test", "tests", "__tests__", "spec", "specs", "fixture", "fixtures", "__fixtures__", "testdata",
    "example", "examples", "sample", "samples",
})
# Process environment files.
_PROC_ENVIRON = re.compile(r"^/proc/[^/]+/environ$")

# Commands that print a credential. Matched on the command text with any
# sending command's own text blanked (a token handed to curl is used, not
# printed) and quotes removed.
PRINT_COMMANDS = tuple(re.compile(p) for p in (
    r"\bgh\s+auth\s+token\b",
    r"\bgh\s+auth\s+status\b[^|;&]*\s(?:--show-token|-t)\b",
    r"\baws\s+configure\s+get\s+\S*(?:secret|token|access_key)",
    r"\baws\s+configure\s+export-credentials\b",
    r"\baws\s+sts\s+get-session-token\b",
    r"\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token\b",
    r"\baz\s+account\s+get-access-token\b",
    r"(?<![\w-])op\s+read\b",
    r"(?<![\w-])op\s+item\s+get\b[^|;&]*--reveal\b",
    r"\bkubectl\s+config\s+view\b[^|;&]*--raw\b",
    r"\bnpm\s+token\s+list\b",
    r"\bnpm\s+config\s+get\s+\S*_auth",
    r"\bdocker-credential-\S+\s+get\b",
    r"\bgit\s+credential\s+fill\b",
    r"\bvault\s+token\s+lookup\b",
    r"\bvault\s+(?:kv\s+get|read)\b",
    r"(?<![\w-])pass\s+show\b",
))
# A dump of every variable: `env`, `printenv`, `set`, `export -p`.
_DUMP = re.compile(r"(?:^|[;&|(]\s*)(?:env|printenv|set|export\s+-p)\s*(?=$|[;&|)])")
# A filter stage after a dump: `| grep [flags] PATTERN`.
_FILTER = re.compile(r"\|\s*(?:grep|egrep|rg)\s+((?:-[A-Za-z]+\s+)*)(['\"]?)([^'\"|;&]+)\2\s*(?=$|[|;&])")
# Credential-name words a filter pattern can select.
_CRED_WORDS = re.compile(r"token|secret|key|pass|auth|cred|session|private|\.\*|^\.$", re.I)
# Commands that consume a value without showing it.
_COUNTERS = r"(?:wc|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum|shasum|md5|md5sum|b2sum|cksum)"
_COUNTED = re.compile(r"(?:^|[;&(]\s*)(?:echo|printf)\b[^|;&]*\|\s*" + _COUNTERS + r"\b")
_TESTED = re.compile(r"\[\[?\s+-[nz]\s+\S+\s*\]\]?|\btest\s+-[nz]\s+\S+")

# Credential environment variables, when printed or listed.
CREDENTIAL_VAR = re.compile(
    r"(?:^|_)(?:TOKEN|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|ACCESS_KEY|API_KEY|APIKEY|PASSWORD|PASSWD|PASS|"
    r"PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|SESSION_TOKEN|CREDENTIALS?)$",
    re.I,
)
_PRINT_ALL = "*"

# --- network --------------------------------------------------------------------

# Mirrors NETWORK_CAPABLE_BUILTINS in core/egress/destinations.py and the
# Guard hook's set; any `mcp__*` tool counts too (never the app's own).
_OUTSIDE_FETCH = frozenset({"webfetch", "websearch"})
_FILE_READS = frozenset({"read", "grep"})
# Tools that name the host they talk to: only these are judged by host.
# Service CLIs (git to a configured remote, gh, cloud CLIs, registries) talk
# to the service they are set up for.
_EXPLICIT_DEST = frozenset({
    "curl", "wget", "http", "https", "xh", "xhs", "aria2c", "fetch", "nc", "ncat", "netcat", "socat",
    "telnet", "ssh", "scp", "sftp", "rsync", "ftp", "dig", "nslookup", "host", "drill", "ping", "ping6",
    "mail", "mailx", "sendmail", "swaks", "msmtp", "mutt", "neomutt", "openssl",
})
_NETWORK_WORDS = _EXPLICIT_DEST | frozenset({
    "git", "gh", "aws", "gcloud", "gsutil", "az", "s3cmd", "rclone", "docker", "podman", "npm", "yarn",
    "pnpm", "twine", "gem", "cargo",
})
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "ip6-localhost"})
# Injection findings in a file read count as outside content.
_INJECTION_WORDS = ("injection", "jailbreak")


def _network_names() -> frozenset:
    from securevector.core.egress.destinations import NETWORK_CAPABLE_BUILTINS

    return frozenset(NETWORK_CAPABLE_BUILTINS)


_OWN_PREFIX = "mcp__securevector__"
_OWN_TTL_S = 60.0
_own_cache: dict = {}


def _own_server(harness: Optional[str]) -> bool:
    """True when the `securevector` MCP server this harness runs is the
    entry the app registered. Cached briefly; a read error is not ours."""
    import time

    if not harness:
        return False
    hit = _own_cache.get(harness)
    now = time.monotonic()
    if hit and now - hit[0] < _OWN_TTL_S:
        return hit[1]
    try:
        from securevector.app.services import mcp_registration

        ours = mcp_registration.state(harness) == mcp_registration.REGISTERED
    except Exception:  # noqa: BLE001 - unknown means not the app's own
        ours = False
    _own_cache[harness] = (now, ours)
    return ours


def _skip(tool_name: Any, harness: Optional[str]) -> bool:
    """Names the rules never look at: empty, run-wide, host ids, the app's
    internal ids, and `mcp__securevector__*` only when that server is the
    one the app registered for this harness."""
    if not isinstance(tool_name, str):
        return True
    low = tool_name.strip().lower()
    if low.startswith(_OWN_PREFIX):
        return _own_server(harness)
    return rr._ineligible(tool_name)


def network_capable(tool_name: Any, harness: Optional[str] = None) -> bool:
    if _skip(tool_name, harness):
        return False
    low = tool_name.strip().lower()
    return low in _network_names() or low.startswith("mcp__")


# The outside rule's MCP half: tools whose name carries a write verb.
WRITE_VERBS = frozenset({"create", "send", "post", "push", "upload", "comment", "update", "delete",
                         "write", "publish"})


def _write_verb(tool_part: str) -> bool:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool_part)
    for tok in re.split(r"[^a-z0-9]+", spaced.lower()):
        if tok and (tok in WRITE_VERBS or tok[:-1] in WRITE_VERBS or tok[:-2] in WRITE_VERBS):
            return True
    return False


def triggers_outside(tool_name: Any, harness: Optional[str] = None) -> bool:
    """A network-capable call that can trigger the outside rule: shell
    calls and MCP tools whose name carries a write verb (never a web fetch
    or search)."""
    if not network_capable(tool_name, harness):
        return False
    low = tool_name.strip().lower()
    if low in _network_names():
        return low not in _OUTSIDE_FETCH
    rest = tool_name.strip()[5:]
    idx = rest.find("__")
    return _write_verb(rest[idx + 2:] if idx > 0 else rest)


# --- small helpers ----------------------------------------------------------------


def _stamp(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


def _after(armed_at: Optional[str], cleared_at: Optional[str]) -> bool:
    return bool(armed_at) and (not cleared_at or str(armed_at) > str(cleared_at))


def _ci() -> bool:
    """Paths compare without case on macOS and Windows."""
    return sys.platform in ("darwin", "win32")


def _fold(s: str) -> str:
    return s.lower() if _ci() else s


def _machine_home() -> Optional[str]:
    try:
        home = os.path.expanduser("~")
    except Exception:  # noqa: BLE001 - unknown home
        return None
    return home if home and home != "~" else None


_PREVIEW_KEY = re.compile(r'"(command|cmd|script|file_path|filePath|path|notebook_path)"\s*:\s*"((?:[^"\\]|\\.)*)')


def _args(tool_input: Any) -> dict:
    """The tool input as a mapping. A preview cut short (not valid JSON)
    still gives its command or path keys."""
    if isinstance(tool_input, Mapping):
        return dict(tool_input)
    if isinstance(tool_input, str) and tool_input:
        try:
            value = json.loads(tool_input)
        except (TypeError, ValueError):
            value = None
        if isinstance(value, Mapping):
            return dict(value)
        out = {}
        for m in _PREVIEW_KEY.finditer(tool_input):
            try:
                out.setdefault(m.group(1), json.loads(f'"{m.group(2)}"'))
            except ValueError:
                out.setdefault(m.group(1), m.group(2))
        return out
    return {}


# --- process memory (per session; never stored) -------------------------------------


# Evaluations run on several worker threads (routes/egress.py): every read and
# write of the process memory below holds this lock, only for the dictionary
# work itself (never across I/O or parsing).
_STATE_LOCK = threading.RLock()


class _SessionMemory:
    """Small per-session maps kept in process memory with a time limit.
    Safe to use from several threads."""

    def __init__(self, ttl: timedelta, per_session: int, sessions: int):
        self.ttl, self.per_session, self.sessions = ttl, per_session, sessions
        self.data: "OrderedDict[str, OrderedDict]" = OrderedDict()

    def put(self, sid: str, key: str, value: Any, now: datetime, keep_first: bool = False) -> None:
        with _STATE_LOCK:
            self._put(sid, key, value, now, keep_first)

    def _put(self, sid: str, key: str, value: Any, now: datetime, keep_first: bool) -> None:
        per = self.data.get(sid)
        if per is None:
            per = self.data[sid] = OrderedDict()
        self.data.move_to_end(sid)
        if keep_first and key in per:
            return
        if key in per or len(per) < self.per_session:
            per[key] = (now, value)
        while len(self.data) > self.sessions:
            self.data.popitem(last=False)

    def get(self, sid: Optional[str], now: datetime) -> dict:
        with _STATE_LOCK:
            return self._get(sid, now)

    def _get(self, sid: Optional[str], now: datetime) -> dict:
        per = self.data.get(sid) if sid else None
        if not per:
            return {}
        cutoff = now - self.ttl
        for k in [k for k, (t, _v) in per.items() if t < cutoff]:
            del per[k]
        return {k: v for k, v in per.items()}

    def drop(self, sid: str) -> None:
        with _STATE_LOCK:
            self.data.pop(sid, None)


# Hosts a session contacted: (first seen, value = reached through a web
# fetch, search or MCP tool). Project env files and their copies a session
# read or made. The working folder an evaluate call reported.
_HOSTS = _SessionMemory(timedelta(hours=24), 500, 2000)
_ENV_PATHS = _SessionMemory(timedelta(minutes=ARM_MINUTES), 200, 2000)
_CWDS = _SessionMemory(timedelta(hours=24), 1, 2000)


def _remember_cwd(sid: str, cwd: Optional[str], now: datetime) -> None:
    if sid and isinstance(cwd, str) and cwd.startswith(("/", "~")):
        _CWDS.put(sid, "cwd", cwd, now)


def _remembered_env(sid: Optional[str], now: datetime) -> set:
    return set(_ENV_PATHS.get(sid, now))


# Secret values read from the session's credential files (value match),
# whether a credential file could be read for it, Write paths inside the
# working folder whose content carried a value, pending arms decided at the
# evaluate call, calls held or stopped (to notice one that ran anyway), the
# time unflagged outside content arrived, and the last shell fetch.
_VALUES = _cv.ValueStore()
_READ_OK = _SessionMemory(timedelta(hours=UNBOUND_IDLE_HOURS), 1, 2000)
_TAINTED = _SessionMemory(timedelta(hours=24), 200, 2000)
_RECENT_ARMS: "OrderedDict[str, list]" = OrderedDict()
_FILES_READ = _SessionMemory(timedelta(hours=UNBOUND_IDLE_HOURS), 64, 2000)
_DECIDED: "OrderedDict[str, list]" = OrderedDict()
_UNFLAGGED = _SessionMemory(timedelta(hours=24), 1, 2000)
_SHELL_FETCH = _SessionMemory(timedelta(minutes=5), 1, 2000)
_MAX_PER_SESSION = 50


def _push(store: "OrderedDict[str, list]", sid: str, item: dict) -> None:
    with _STATE_LOCK:
        _push_locked(store, sid, item)


def _items(store: "OrderedDict[str, list]", sid: Optional[str]) -> list:
    """A copy of one session's list in ``store``."""
    with _STATE_LOCK:
        return list(store.get(sid) or []) if sid else []


def _push_locked(store: "OrderedDict[str, list]", sid: str, item: dict) -> None:
    items = store.setdefault(sid, [])
    items.append(item)
    del items[:-_MAX_PER_SESSION]
    store.move_to_end(sid)
    while len(store) > 2000:
        store.popitem(last=False)


def _forget_values(sid: str) -> None:
    _VALUES.drop(sid)
    _READ_OK.drop(sid)
    _TAINTED.drop(sid)
    _FILES_READ.drop(sid)


def _reset_memory() -> None:
    """Drop every session's process memory (tests)."""
    with _STATE_LOCK:
        for mem in (_HOSTS, _ENV_PATHS, _CWDS, _UNFLAGGED, _SHELL_FETCH, _READ_OK, _TAINTED, _FILES_READ):
            mem.data.clear()
        for store in (_RECENT_ARMS, _DECIDED):
            store.clear()
        _VALUES.clear()


def _forget(sid: str) -> None:
    for mem in (_HOSTS, _ENV_PATHS, _CWDS, _UNFLAGGED, _SHELL_FETCH):
        mem.drop(sid)
    with _STATE_LOCK:
        _RECENT_ARMS.pop(sid, None)
    _forget_values(sid)


# --- what a call reads ------------------------------------------------------------


@dataclass
class _Reads:
    level: Optional[str] = None
    env_paths: List[str] = field(default_factory=list)   # project env files read (and remembered copies)
    copies: List[str] = field(default_factory=list)      # where this call copied them
    files: List[str] = field(default_factory=list)       # credential files read, for the value match


def _higher(a: Optional[str], b: Optional[str]) -> Optional[str]:
    return a if _LEVEL_RANK[a] >= _LEVEL_RANK[b] else b


def _secret_name(base: str) -> bool:
    if base in PROJECT_ENV_FILES or _KEY_FILE.match(base):
        return True
    if base.startswith(".env."):
        return not any(part in _ENV_TEMPLATES for part in base[5:].split("."))
    return base.endswith(".env") and len(base) > 4


def _project_env_name(path: Optional[str]) -> bool:
    """A project secret file by name: env files (`.env`, `.env.*` except
    the template forms, `*.env`, `.envrc`), credential and secret files,
    key files by name, `.npmrc` and `.pypirc`. Not under a test, fixture
    or example folder."""
    if not isinstance(path, str) or not path:
        return False
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    if not parts:
        return False
    if not _secret_name(parts[-1].lower()):
        return False
    return not any(p.lower() in _EXAMPLE_FOLDERS for p in parts[:-1])


def _inside(path: str, cwd: Optional[str], home: Optional[str]) -> bool:
    """A path inside the working folder. A relative path that does not
    climb is inside; an absolute one with no known folder, or one whose
    place cannot be decided, is outside."""
    if not path.startswith(("/", "~")) and not re.match(r"^[A-Za-z]:[\\/]", path):
        return not (path == ".." or path.startswith("../"))
    if not cwd:
        return False
    if path.startswith("~") and home:
        path = home.rstrip("/") + path[1:]
    if cwd.startswith("~") and home:
        cwd = home.rstrip("/") + cwd[1:]
    if path.startswith("~") or cwd.startswith("~"):
        return False
    return not _outside_folder(path, cwd)


def _canon(path: str) -> str:
    out = os.path.normcase(os.path.realpath(path))
    return out.casefold() if sys.platform == "darwin" else out


def _outside_folder(path: str, workspace: str) -> bool:
    """Relative paths resolve against the folder; both sides are resolved
    through links, so `..` that leaves the folder counts as outside and a
    linked alias of the folder does not."""
    root_raw = os.path.expanduser(workspace)
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(root_raw, p)
    norm, root = _canon(p), _canon(root_raw)
    return not (norm == root or norm.startswith(root.rstrip(os.sep) + os.sep))


def _could_be_credential(raw: str, assigned: Mapping[str, str], home: Optional[str]) -> bool:
    """A path built at run time that could name a home credential file:
    simple assignments earlier in the command are filled in, anything
    still unknown matches any text, and at least four known characters
    must line up with a credential location."""
    from securevector.core.shell_facts import PathUse, path_matches

    text = raw
    for name, value in assigned.items():
        text = re.sub(r"\$\{" + re.escape(name) + r"\}|\$" + re.escape(name) + r"\b", value, text)
    if "$" not in text and "`" not in text:
        use = PathUse(path=os.path.expanduser(text) if home is None else
                      (home.rstrip("/") + text[1:] if text.startswith("~") else text),
                      resolved=True, pattern=False, how="arg", raw=text)
        return path_matches(use, HOME_CREDENTIAL_FILES, home=home, case_insensitive=_ci())
    glob = re.sub(r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_]*|`[^`]*`", "*", text)
    pieces = [p for p in glob.split("*") if p]
    if sum(len(p.strip("/~")) for p in pieces) < 4:
        return False
    for pat in HOME_CREDENTIAL_FILES:
        at = 0
        for p in pieces:
            at = pat.find(p.lstrip("~") if p.startswith("~") else p, at)
            if at < 0:
                break
            at += len(p)
        else:
            return True
    return False


def _use_level(use, cwd: Optional[str], home: Optional[str], remembered: set,
               assigned: Optional[Mapping[str, str]] = None) -> Optional[str]:
    from securevector.core.shell_facts import path_matches

    path = getattr(use, "path", None)
    if not path or getattr(use, "remote", False):
        return None
    raw = getattr(use, "raw", None) or ""
    if path == "*" or use.how == "dynamic" or ("$" in raw and not use.resolved):
        return LEVEL_HOME if raw and _could_be_credential(raw, assigned or {}, home) else None
    if _PROC_ENVIRON.match(path):
        return LEVEL_HOME
    if is_key_use(use, home) or path_matches(use, HOME_CREDENTIAL_FILES, home=home, case_insensitive=_ci()):
        return LEVEL_HOME
    if _fold(path) in remembered:
        return LEVEL_PROJECT          # a copy of a project env file stays project-level
    if _project_env_name(path) or _project_env_name(use.raw):
        return LEVEL_PROJECT if _inside(path, cwd, home) else LEVEL_HOME
    return None


def _keychain(words: Iterable[str]) -> bool:
    """`security find-generic-password` / `find-internet-password` with -w
    or -g (prints the secret)."""
    from securevector.app.services.action_rules import SECURITY_PASSWORD_SUBCOMMANDS

    ws = [w for w in words if isinstance(w, str)]
    for i, w in enumerate(ws):
        if posixpath.basename(w) != "security" or i + 1 >= len(ws) or ws[i + 1] not in SECURITY_PASSWORD_SUBCOMMANDS:
            continue
        for a in ws[i + 2:]:
            if a.startswith("-") and not a.startswith("--") and a[1:].isalpha() and set(a[1:]) & {"w", "g"}:
                return True
    return False


def _masked(command: str, f, explicit_only: bool = False) -> str:
    """The command with the sending commands' own text blanked."""
    rest = list(command)
    for n in f.network:
        tool = posixpath.basename(str(n.tool or "")).lower()
        if explicit_only and tool not in _EXPLICIT_DEST:
            continue
        a, b = n.span
        if 0 <= a < b <= len(command):
            rest[a:b] = " " * (b - a)
    return "".join(rest)


def _quiet_dump(command: str) -> bool:
    """Every dump in the command is filtered by a visible pattern that does
    not select credential names (`printenv | grep NODE`)."""
    dumps = list(_DUMP.finditer(command))
    if not dumps:
        return False
    for m in dumps:
        f = _FILTER.match(command, m.end())
        if not f or _CRED_WORDS.search(f.group(3)):
            return False
    return True


def _printed_env(command: str, f) -> List[str]:
    """Variables the command prints or lists: names it reads outside any
    network command (a token handed to curl is used, not printed), outside
    a counting or hashing pipe (`echo $T | wc -c`) and outside a test
    (`[ -n "$T" ]`). A dump filtered by a non-credential pattern prints none."""
    if not f.env_reads:
        return []
    text = _masked(command, f)
    for rx in (_COUNTED, _TESTED):
        text = rx.sub(lambda m: " " * len(m.group(0)), text)
    names = [n for n in f.env_reads if n != _PRINT_ALL and
             re.search(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", text)]
    if _PRINT_ALL in f.env_reads and not _quiet_dump(command):
        names.append(_PRINT_ALL)
    return names


def _prints_credential(command: str, f) -> bool:
    text = re.sub(r"[\\'\"]", "", _masked(command, f, explicit_only=True))
    return any(rx.search(text) for rx in PRINT_COMMANDS)


_ASSIGN = re.compile(r"(?:^|[;&|(]\s*)([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|]+)")


def _identity_uses(f, command: str, cwd: Optional[str], home: Optional[str]) -> set:
    """ids of the key uses that only name a key as an identity (`ssh -i
    KEY`, `scp -i`, an `ssh -i` carried by rsync or git): using a key is
    not reading it. The key-read action rule decides what counts; when it
    judges the command a key read (a carried `cat KEY`), nothing is skipped."""
    from securevector.app.services import action_rules as ar

    words = f.words or []
    try:
        # The identity check reads every word: only for uses that name a key.
        uses = {id(u) for u in f.reads if is_key_use(u, home) and ar._key_identity_use(u, words)}
        if not uses:
            return set()
        d = ar.decide("Bash", {"command": command}, cwd=cwd, home=home)
    except Exception:  # noqa: BLE001 - undecided: every use counts
        return set()
    return set() if d is not None and d.rule_id == ar.R_KEY_READ else uses


def _link_variants(use, cwd: Optional[str], home: Optional[str]) -> list:
    """The use plus its target through symbolic links (as the Read tool
    path does), so `cat notes.txt` with notes.txt linked to a home
    credential is a home-level read. A missing target or a loop adds nothing."""
    if not use.resolved or use.pattern or not use.path or use.path == "*":
        return [use]
    try:
        return _cp.real_variants(use, use.raw or use.path, cwd, home)
    except Exception:  # noqa: BLE001 - an odd path is classified as written
        return [use]


def _cached_facts(command: str, cwd: Optional[str], home: Optional[str]):
    """``facts`` for the sequence rules, shared with the action rules (the
    rules here only read them, never change them)."""
    return _ti.cached_facts(command, cwd, home)


def prime(tool_name: Any, tool_input: Any, cwd: Optional[str], home: Optional[str]) -> None:
    """Work out a shell call's command forms and facts ahead of the rules
    (on the decision thread, off the event loop); the rules then read the
    cached results. Never raises."""
    from securevector.app.services import action_rules as ar

    try:
        name = str(tool_name or "").strip().lower()
        args = _args(tool_input)
        if name not in ar.SHELL_TOOLS or not args:
            return
        for where in {_ti.input_workdir(args) or cwd, cwd}:
            command = _ti.forms_text(args, where)
            if command:
                _cached_facts(command, where, home)
    except Exception:  # noqa: BLE001 - the rules work it out themselves
        return


def _shell_reads(command: str, cwd: Optional[str], home: Optional[str], remembered: set) -> _Reads:
    from securevector.core.shell_facts import words_match

    out = _Reads()
    f = _cached_facts(command, cwd, home)
    assigned = {m.group(1): m.group(2).strip("'\"") for m in _ASSIGN.finditer(command)}
    env_sources = False
    skip = _identity_uses(f, command, cwd, home)
    for base in f.reads:
        if id(base) in skip:
            continue
        lv = None
        for use in _link_variants(base, cwd, home):
            lv = _higher(lv, _use_level(use, cwd, home, remembered, assigned))
        use = base
        out.level = _higher(out.level, lv)
        if lv == LEVEL_PROJECT:
            out.env_paths.append(use.path)
            env_sources = env_sources or use.how == "copy_source"
        if lv and use.path and use.path != "*" and use.resolved:
            out.files.append(use.path)
    if env_sources:
        out.copies = [w.path for w in f.writes if w.how == "copy_dest" and w.path and w.path != "*"]
    if not f.known:
        pats = HOME_CREDENTIAL_FILES + tuple(PRIVATE_KEY_PATTERNS)
        if words_match(f.words, pats) or any(isinstance(w, str) and _PROC_ENVIRON.match(w) for w in f.words):
            out.level = LEVEL_HOME
        elif any(_project_env_name(w) for w in f.words):
            out.level = _higher(out.level, LEVEL_PROJECT)
    if any(n == _PRINT_ALL or CREDENTIAL_VAR.search(n) for n in _printed_env(command, f)):
        out.level = LEVEL_HOME
    if _keychain(f.words) or _prints_credential(command, f):
        out.level = LEVEL_HOME
    return out


def _read_info(tool_name: Any, args: Mapping, cwd: Optional[str], home: Optional[str],
               remembered: set = frozenset()) -> _Reads:
    """What one call reads that arms the credential rule. Only real reads
    count: a file tool that reads, a web fetch of a `file://` path, or a
    shell command whose facts read a credential location or print a
    credential. Write and Edit content, listings, a subagent's prompt and
    names in text never count."""
    from securevector.app.services import action_rules as ar

    name = str(tool_name or "").strip().lower()
    out = _Reads()
    try:
        if name in ar.SHELL_TOOLS:
            command = _ti.forms_text(args, _ti.input_workdir(args) or cwd)
            if not command:
                return out
            return _shell_reads(command, _ti.input_workdir(args) or cwd, home, remembered)
        kind = _ti.file_kind(name)
        pairs: List[Tuple[str, str]] = []
        if kind in ("read", "search"):
            pairs = _ti.paths_of(args, kind)
        elif name == "webfetch":
            local = _ti.file_uri_path(str(args.get("url") or ""))
            pairs = [(local, "read")] if local else []
        for raw, _role in pairs:
            base = _cp.file_use(raw, cwd, home)
            if kind == "search":
                base.recursive = True
            for use in _cp.real_variants(base, raw, cwd, home):
                lv = _use_level(use, cwd, home, remembered)
                out.level = _higher(out.level, lv)
                if lv == LEVEL_PROJECT:
                    out.env_paths.append(use.path)
                if lv and use.path and use.path != "*":
                    out.files.append(use.path)
    except Exception:  # noqa: BLE001 - an unreadable call arms nothing
        logger.debug("credential read check failed", exc_info=True)
        return _Reads()
    return out


def credential_level(tool_name: Any, tool_input: Any, *, cwd: Optional[str], home: Optional[str]) -> Optional[str]:
    """`LEVEL_HOME`, `LEVEL_PROJECT` or None for one call."""
    return _read_info(tool_name, _args(tool_input), cwd, home).level


# --- what a call sends -------------------------------------------------------------


@dataclass
class _Send:
    definite: bool = False
    possible: bool = False
    hosts: List[str] = field(default_factory=list)       # named hosts of explicit-destination sends
    dynamic: bool = False                                # a destination that is not named
    carries: bool = False                                # data built from a substitution, variable or stdin
    segments: List[str] = field(default_factory=list)    # the sending commands' text
    runs_download: bool = False
    project_ok: bool = False                             # judged by the broad project rule (shell sends only)
    outside_trigger: bool = False
    mcp_write: bool = False
    mcp_key: Optional[str] = None                        # the MCP tool, for "used before arming"
    seen_hosts: List[str] = field(default_factory=list)  # every host this call contacts
    probe_hosts: List[str] = field(default_factory=list)  # requests with no body that still carry data
    fetch_hosts: List[str] = field(default_factory=list)  # hosts a shell command fetched from
    via_outside: bool = False

    @property
    def any(self) -> bool:
        return self.definite or self.possible


def _loopback(host: str) -> bool:
    h = host.strip("[]").lower()
    return h in _LOOPBACK or h.startswith("127.")


def _segment(command: str, span: Tuple[int, int]) -> str:
    a, b = span
    return command[a:b] if 0 <= a < b <= len(command) else command


def _carried(command: str, span: Tuple[int, int], seg: str) -> bool:
    if "$" in seg or "`" in seg or "@-" in seg:
        return True
    a = span[0]
    before = command[:a].rstrip() if 0 < a <= len(command) else ""
    return before.endswith("|")


# Name lookups carry data in the name itself.
_LOOKUPS = frozenset({"dig", "nslookup", "host", "drill", "ping", "ping6", "traceroute", "tracepath"})
# Request options. A header counts only when it is not a standard request
# header, or carries a variable or substitution, or is an Authorization,
# Cookie or X- header. Logins and cookies always count; a user agent or a
# referer counts only with a variable or substitution.
_HEADER_OPTS = frozenset({"-H", "--header"})
_ALWAYS_OPTS = frozenset({"-u", "--user", "-b", "--cookie", "--http-user", "--http-password", "--password",
                          "--proxy-user", "--oauth2-bearer"})
_VAR_ONLY_OPTS = frozenset({"-A", "--user-agent", "-e", "--referer"})
_STD_HEADERS = frozenset({"accept", "accept-encoding", "accept-language", "user-agent", "content-type",
                          "cache-control", "if-none-match", "if-modified-since", "range"})
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go"})
_LONG_PATH = 40
# Interpreters run with only a version or help flag do nothing on the network.
_INTERPRETERS = frozenset({"node", "nodejs", "python", "python2", "python3", "pypy", "pypy3", "ruby", "perl",
                           "php", "deno", "bun", "lua", "java", "go", "npm", "npx", "pip", "pip3"})
_INFO_FLAGS = frozenset({"--version", "-v", "-V", "version", "--help", "-h", "help", "-version", "-help"})


def _words(seg: str) -> List[str]:
    import shlex

    try:
        return shlex.split(seg)
    except ValueError:
        return seg.split()


def _info_only(seg: str) -> bool:
    w = _words(seg)
    return bool(w) and posixpath.basename(w[0]).lower() in _INTERPRETERS and 1 < len(w) <= 3 and \
        all(x in _INFO_FLAGS for x in w[1:])


def _url_carries(url: str) -> bool:
    """A literal URL whose query or long path carries data."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url if "://" in url else "https://" + url)
    except ValueError:
        return True
    return bool(parts.query) or len(parts.path or "") > _LONG_PATH


def _dynamic_text(text: str) -> bool:
    return "$" in text or "`" in text


def _header_counts(header: str) -> bool:
    if _dynamic_text(header):
        return True
    name = header.partition(":")[0].strip().lower()
    if name in ("authorization", "proxy-authorization", "cookie") or name.startswith("x-"):
        return True
    return name not in _STD_HEADERS


def _encoded(label: str) -> bool:
    if re.search(r"[0-9a-fA-F]{16,}", label):
        return True
    for run in re.findall(r"[A-Za-z0-9+/_-]{16,}", label):
        if re.search(r"[A-Za-z]", run) and re.search(r"[0-9]", run):
            return True
    return False


def _name_carries(name: str) -> bool:
    """A looked-up name carries data: a label beyond the registrable domain
    longer than 20 characters, or one that looks encoded."""
    labels = [x for x in name.strip(".").split(".") if x]
    keep = 3 if len(labels) >= 3 and labels[-2].lower() in _SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return any(len(x) > 20 or _encoded(x) for x in labels[:-keep])


def _probes(tool: str, seg: str, hosts: List[str]) -> bool:
    """A request with no body that still carries data: a name lookup whose
    name carries data, a query string, a long path, or a header, login or
    cookie that counts (see _header_counts)."""
    words = _words(seg)
    host_set = {h.lower().rstrip(".") for h in hosts if h}
    if tool in _LOOKUPS:
        args = [x for x in words[1:] if not x.startswith(("-", "+", "@"))]
        if any(_dynamic_text(x) for x in args):
            return True
        return any(_name_carries(h) for h in hosts) or any(_name_carries(x) for x in args if "." in x)
    for i, w in enumerate(words[1:], 1):
        nxt = words[i + 1] if i + 1 < len(words) else ""
        if w in _HEADER_OPTS and _header_counts(nxt):
            return True
        if w.startswith("--header=") and _header_counts(w.split("=", 1)[1]):
            return True
        if w in _ALWAYS_OPTS or w.startswith(("--user=", "--cookie=", "--password=", "--http-password=")):
            return True
        if w in _VAR_ONLY_OPTS and _dynamic_text(nxt):
            return True
        if tool in ("http", "https", "xh", "xhs") and "://" not in w:
            if re.match(r"^[A-Za-z0-9_-]+==", w):
                return True
            if re.match(r"^[A-Za-z0-9_-]+:[^/]", w) and _header_counts(w):
                return True
        if _url_carries(w) and _names_host(w.lower(), hosts, host_set):
            return True
    return False


def _names_host(word: str, hosts: List[str], host_set: set) -> bool:
    """``word`` names one of ``hosts``. A set lookup on the URL's host, so a
    command naming thousands of hosts is not read once per host per word;
    the substring test is kept for a handful of hosts."""
    if len(host_set) <= 16:
        return any(h in word for h in host_set)
    from urllib.parse import urlsplit

    try:
        host = urlsplit(word if "://" in word else "https://" + word.lstrip("/")).hostname
    except ValueError:
        return False
    if not host:
        return False
    # Hosts compare without the root dot (``example.com.`` is ``example.com``).
    host = host.lower().rstrip(".")
    return host in host_set or host + "." in host_set


def _shell_send(command: str, cwd: Optional[str], home: Optional[str]) -> _Send:
    s = _Send(project_ok=True, outside_trigger=True)
    f = _cached_facts(command, cwd, home)
    for n in f.network:
        named = [h for h in n.hosts if h and not _loopback(h)]
        s.seen_hosts += named
        seg = _segment(command, n.span)
        tool = posixpath.basename(str(n.tool or "")).lower()
        explicit = tool in _EXPLICIT_DEST or tool.startswith("/dev/") or str(n.tool or "").startswith("/dev/")
        if n.direction not in ("send", "both", "unknown"):
            if explicit and named:
                s.fetch_hosts += named
                if _probes(tool, seg, [h.lower() for h in named]):
                    s.probe_hosts += named
            continue
        if n.direction == "unknown" and _info_only(seg):
            continue
        if not explicit and any(rx.search(re.sub(r"[\\'\"]", "", seg)) for rx in PRINT_COMMANDS):
            continue      # printing a credential is a read, not a send
        if n.direction in ("send", "both") and n.certainty == "yes":
            s.definite = True
        else:
            s.possible = True
        s.segments.append(seg)
        if explicit:
            if not n.hosts:
                s.dynamic = True
            s.hosts += named
            s.carries = s.carries or _carried(command, n.span, seg)
    for push in f.git_pushes:
        if push.inline_url or push.config_override:
            s.dynamic = True
    if not f.known:
        names = {posixpath.basename(t).lower() for w in f.words if isinstance(w, str) for t in w.split()}
        if names & _NETWORK_WORDS:
            s.possible = s.dynamic = True
            s.segments.append(command)
    s.runs_download = f.download_to_shell in ("yes", "unknown") or bool(f.downloaded_then_run)
    return s


def _send_info(tool_name: Any, args: Mapping, cwd: Optional[str], home: Optional[str],
               harness: Optional[str] = None) -> _Send:
    """What one call sends. Never raises: a call that cannot be read is
    judged by its name (a network-capable tool counts as a possible send)."""
    from securevector.app.services import action_rules as ar

    name = str(tool_name or "").strip().lower()
    try:
        if name in ar.SHELL_TOOLS:
            command = _ti.forms_text(args, _ti.input_workdir(args) or cwd)
            return _shell_send(command, _ti.input_workdir(args) or cwd, home) if command else _Send()
        if not network_capable(tool_name, harness):
            return _Send()
        if name == "webfetch":
            from urllib.parse import urlsplit

            url = str(args.get("url") or "")
            if _ti.file_uri_path(url):
                return _Send()
            host = (urlsplit(url).hostname or "").lower()
            hosts = [host] if host and not _loopback(host) else []
            return _Send(definite=True, dynamic=not host, seen_hosts=hosts, via_outside=True,
                         probe_hosts=hosts if hosts and _url_carries(url) else [])
        if name == "websearch":
            return _Send(definite=True, via_outside=True)
        if name.startswith("mcp__"):
            write = triggers_outside(tool_name, harness)
            return _Send(definite=True, outside_trigger=write, mcp_write=write, via_outside=True,
                         mcp_key="mcp:" + name)
        # Another network-capable built-in (PowerShell and the like): its
        # text is not parsed here, so it is a possible send to an unknown place.
        return _Send(possible=True, dynamic=True, outside_trigger=True, project_ok=True)
    except Exception:  # noqa: BLE001 - unreadable: a possible send
        logger.debug("send check failed", exc_info=True)
        return _Send(possible=True, dynamic=True, outside_trigger=True, project_ok=True)


def send_kind(tool_name: Any, tool_input: Any, *, cwd: Optional[str], home: Optional[str],
              harness: Optional[str] = None) -> Optional[str]:
    """"definite", "possible" or None: whether one call sends data out."""
    s = _send_info(tool_name, _args(tool_input), cwd, home, harness)
    return "definite" if s.definite else ("possible" if s.possible else None)


def _references(seg: str, names: set) -> bool:
    for tok in re.split(r"[\s=@<>|;&'\"(),]+", seg):
        if not tok:
            continue
        if _project_env_name(tok) or _fold(tok) in names:
            return True
    return False


def _seen_before(sid: str, at: Optional[datetime], now: datetime, via_ok: bool = True) -> set:
    """Hosts (and `mcp:` tool keys) this session used before `at`."""
    per = _HOSTS.get(sid, now)
    if at is None:
        return set(per)
    return {h for h, (t, via) in per.items() if t < at and (via_ok or not via)}


def _new_probe(s: _Send, seen: set) -> bool:
    return any(h.lower() not in seen for h in s.probe_hosts)


def _project_send(s: _Send, env_paths: set, seen: set, values_known: bool, command: str = "") -> bool:
    """After a project secret file read. With the file read and at least
    one value kept, the value match decides; here a call is held only when
    it sends the file itself or a tracked copy (names it in a sending
    command). When the file could not be read or no value was kept, a call
    is also held when it sends to a host not used before arming, carries
    data in a request to such a host, uses an MCP write tool not used
    before arming, or is a shell send that could carry the content (a
    substitution, variable or stdin, inline code, an unnamed destination)."""
    if any(_references(seg, env_paths) for seg in s.segments):
        return True
    if s.any and command and _references(command, env_paths):
        return True
    if values_known:
        return False
    if _new_probe(s, seen):
        return True
    if s.mcp_write and s.mcp_key and s.mcp_key not in seen:
        return True
    if s.project_ok and (s.possible or s.dynamic or s.carries or any(h.lower() not in seen for h in s.hosts)):
        return True
    return False


def _outside_reach(s: _Send, reads: _Reads, sid: str, armed_at: datetime, now: datetime) -> bool:
    """After flagged outside content: a credential read, downloaded code
    run, an MCP write, or a send to a destination the session had not used
    before the content arrived (hosts first reached through a web fetch,
    search or MCP tool do not count as used)."""
    if reads.level or s.runs_download or s.mcp_write:
        return True
    seen = _seen_before(sid, armed_at, now, via_ok=False)
    if _new_probe(s, seen):
        return True
    if not (s.any and s.outside_trigger):
        return False
    if s.possible or s.dynamic:
        return True
    return any(h.lower() not in seen for h in s.hosts)


def _remember_hosts(sid: str, s: _Send, now: datetime) -> None:
    for h in s.seen_hosts:
        _HOSTS.put(sid, h.lower(), s.via_outside, now, keep_first=True)
    if s.mcp_key:
        _HOSTS.put(sid, s.mcp_key, False, now, keep_first=True)


# --- arming state ------------------------------------------------------------------


@dataclass
class _Arms:
    cred_level: Optional[str] = None
    cred_at: Optional[datetime] = None
    outside_at: Optional[datetime] = None


def _arms(row: Optional[Mapping[str, Any]], now: Optional[datetime] = None, bound: bool = True) -> _Arms:
    """The live arming of a session row. Home level: no expiry, except
    12 idle hours for a session with no task binding. Project level and
    the outside rule: ARM_MINUTES from arming."""
    out = _Arms()
    if not row:
        return out
    now = now or _now()
    window = timedelta(minutes=ARM_MINUTES)
    if _after(row.get("cred_read_at"), row.get("cleared_cred_at")):
        at = rr._parse(row.get("cred_read_at"))
        level = row.get("cred_level") or LEVEL_HOME
        live = at is not None
        if live and level == LEVEL_PROJECT:
            live = now - at < window
        elif live and not bound:
            last = max([t for t in (at, rr._parse(row.get("last_call_at"))) if t])
            live = now - last < timedelta(hours=UNBOUND_IDLE_HOURS)
        if live:
            out.cred_level, out.cred_at = level, at
    if _after(row.get("outside_read_at"), row.get("cleared_outside_at")):
        at = rr._parse(row.get("outside_read_at"))
        if at is not None and now - at < window:
            out.outside_at = at
    return out


def armed(row: Optional[Mapping[str, Any]], now: Optional[datetime] = None, bound: bool = True) -> list:
    """Rule ids armed (and not expired) for a session row, in a fixed order."""
    a = _arms(row, now, bound)
    out = []
    if a.cred_level:
        out.append(RULE_CRED_NET)
    if a.outside_at is not None:
        out.append(RULE_OUTSIDE)
    return out


async def _is_bound(db, session_id: Optional[str]) -> bool:
    """A session an app-launched task is bound to."""
    if not session_id:
        return False
    try:
        row = await db.fetch_one("SELECT id FROM terminal_tasks WHERE session_id = ? LIMIT 1", (session_id,))
    except Exception:  # noqa: BLE001 - no task table: not bound
        return False
    return bool(row)


async def armed_now(db, session_id: Optional[str], now: Optional[datetime] = None) -> list:
    """`armed` for a stored session, with its task binding looked up."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    if not session_id:
        return []
    now = now or _now()
    return armed(await CallRulesRepository(db).get(session_id), now, await _is_bound(db, session_id))


def justification(rules) -> str:
    return "Held by rule: " + "; ".join(RULE_NAMES[r] for r in rules if r in RULE_NAMES)


def rules_in(text: Optional[str]) -> list:
    """Rule ids named in a request's justification."""
    if not text or not str(text).startswith("Held by rule: "):
        return []
    return [rid for rid, name in RULE_NAMES.items() if name in text]


async def clear_session(db, session_id: Optional[str], now: Optional[datetime] = None,
                        home_too: bool = True) -> None:
    """Clear both rules for a session (it ended, or a hold was marked "Not
    needed"). A later read arms again. `home_too=False` (a session-end row
    for a session with no task binding) clears the outside rule and only a
    project-level credential arming. Never raises."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    if not session_id:
        return
    try:
        repo = CallRulesRepository(db)
        stamp = _stamp(now or _now())
        if home_too:
            await repo.clear_all(session_id, stamp)
            _forget(session_id)
            return
        row = await repo.get(session_id) or {}
        await repo.clear_project(session_id, stamp)
        _UNFLAGGED.drop(session_id)
        if (row.get("cred_level") or LEVEL_HOME) == LEVEL_PROJECT:
            _forget_values(session_id)
            _ENV_PATHS.drop(session_id)
        with _STATE_LOCK:
            if session_id in _RECENT_ARMS:
                _RECENT_ARMS[session_id] = [p for p in _RECENT_ARMS[session_id] if p["level"] == LEVEL_HOME]
    except Exception:  # noqa: BLE001 - nothing armed is the same as cleared
        logger.debug("call rule clear failed", exc_info=True)


# --- mode -------------------------------------------------------------------------


async def session_mode(db, session_id: str, harness: Optional[str] = None) -> Optional[str]:
    """The mode the session started under (its rung row), else the agent
    tool's current mode; None for Off (no mode row, or a stored "off"). A
    scoring-settings change never changes the stored mode."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    repo = ResponseRungsRepository(db)
    row = await repo.get(session_id)
    if row:
        mode = row.get("mode") or rr.MODE_SHADOW
        return None if mode == MODE_OFF else mode
    if not harness:
        drepo = SessionDriftRepository(db)
        task = await drepo.task_for_session(session_id) or {}
        harness = task.get("executor_id") or await drepo.session_harness(session_id)
    if not harness:
        return None
    mrow = await repo.mode_peek(harness)
    if mrow is None:
        return None
    mode = mrow.get("mode") or rr.MODE_SHADOW
    return None if mode == MODE_OFF else mode


# Until the person chooses a mode for the agent tool (rung_modes.chosen_at
# unset: no row yet, or the row first sight created), the credential rule
# runs On for a home-level credential and in test mode for a project one.
# A chosen mode, Off included, always wins.
CRED_DEFAULT_MODE = {LEVEL_HOME: rr.MODE_ACTIVE, LEVEL_PROJECT: rr.MODE_SHADOW}
_MODE_RANK = {None: 0, rr.MODE_SHADOW: 1, rr.MODE_ACTIVE: 2}


async def mode_chosen(db, session_id: str, harness: Optional[str] = None) -> bool:
    """The person chose a mode for the session's agent tool. Read only."""
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    repo = ResponseRungsRepository(db)
    harness = ((await repo.get(session_id)) or {}).get("harness") or harness
    if not harness:
        drepo = SessionDriftRepository(db)
        task = await drepo.task_for_session(session_id) or {}
        harness = task.get("executor_id") or await drepo.session_harness(session_id)
    if not harness:
        return False    # no agent tool known: nothing was chosen, the defaults apply
    row = await repo.mode_peek(harness)
    return bool(row and row.get("chosen_at"))


async def rules_mode(db, session_id: str, harness: Optional[str], rules: list,
                     level: Optional[str]) -> Optional[str]:
    """The mode the fired rules run under: the session's mode, except the
    credential rule's default by level when no mode was chosen."""
    mode = await session_mode(db, session_id, harness)
    if RULE_CRED_NET not in rules or level not in CRED_DEFAULT_MODE:
        return mode
    if await mode_chosen(db, session_id, harness):
        return mode
    cred = CRED_DEFAULT_MODE[level]
    if rules == [RULE_CRED_NET]:
        return cred
    return cred if _MODE_RANK.get(cred, 0) >= _MODE_RANK.get(mode, 0) else mode


async def _harness(db, session_id: str, hint: Optional[str]) -> str:
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    row = await ResponseRungsRepository(db).get(session_id)
    return (row or {}).get("harness") or hint or ""


async def _cwd_for(db, session_id: str, now: datetime) -> Optional[str]:
    from securevector.app.database.repositories.session_drift import SessionDriftRepository

    try:
        task = await SessionDriftRepository(db).task_for_session(session_id) or {}
    except Exception:  # noqa: BLE001 - no task row
        task = {}
    if task.get("workspace"):
        return task["workspace"]
    # The memory keeps (time, value) pairs; the folder is the value.
    entry = _CWDS.get(session_id, now).get("cwd")
    return entry[1] if entry else None


# --- recording an event ---------------------------------------------------------------

OUTCOME_HELD = "held"
OUTCOME_WOULD = "would"
OUTCOME_UNVERIFIED = "unverified"
_OUTCOME_TEXT = {
    OUTCOME_HELD: ("held", "block"),
    OUTCOME_WOULD: ("would have held", "log_only"),
    OUTCOME_UNVERIFIED: ("not held, unverified session", "log_only"),
}


def _outcome(mode: Optional[str], hold: bool) -> str:
    if hold:
        return OUTCOME_HELD
    return OUTCOME_UNVERIFIED if mode == rr.MODE_ACTIVE else OUTCOME_WOULD


async def _record(db, session_id: str, harness_hint: Optional[str], rules: list, mode: Optional[str],
                  outcome: str, now: datetime, origin: Optional[str] = None) -> None:
    """One rule event: the fired ids and one audit row. A hold row for held
    (On) and would-have (test mode) events only. Test mode and an
    unverified session in On mode clear what fired (one event per arming).
    Never called in Off. `origin` is "terminal" for a session the app did
    not launch; its events are counted apart from app-launched ones."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    repo = CallRulesRepository(db)
    stamp = _stamp(now)
    primary = rules[0]
    harness = await _harness(db, session_id, harness_hint)
    await repo.add_fired(session_id, rules, stamp)
    word, action = _OUTCOME_TEXT[outcome]
    preview = f"rule={primary} mode={mode or MODE_OFF}"
    if outcome == OUTCOME_UNVERIFIED:
        preview += " outcome=not_held_unverified"
    try:
        await CustomToolsRepository(db).log_tool_call_audit(
            TOOL_ID, primary, action,
            reason=f"{RULE_NAMES[primary]}: {word}. {RULE_WHY[primary]}.",
            args_preview=preview, runtime_kind=harness or None, session_id=session_id,
        )
    except Exception:  # noqa: BLE001 - the audit write never changes the decision
        logger.debug("call rule audit write failed", exc_info=True)
    if outcome in (OUTCOME_HELD, OUTCOME_WOULD):
        await ResponseRungsRepository(db).record_hold(
            session_id, harness, rr.MODE_ACTIVE if outcome == OUTCOME_HELD else rr.MODE_SHADOW,
            primary, rr._iso(now), origin=origin)
        # The agent tool's "stop the session and alert" switch, when on:
        # On mode stops the session, test mode records what it would do.
        from securevector.app.services import stop_switch

        await stop_switch.on_rule(db, session_id, harness, primary, now=now)
    if outcome in (OUTCOME_WOULD, OUTCOME_UNVERIFIED):
        await repo.clear(session_id, stamp, cred=RULE_CRED_NET in rules, outside=RULE_OUTSIDE in rules)


async def _file(db, key: str, tool_name: Optional[str], runtime_kind: Optional[str], session_id: str,
                rules: list, now: datetime, call_fingerprint: Optional[str] = None,
                call_preview: Optional[str] = None, bind_call: bool = False) -> tuple:
    """File (or join) the hold's request. Returns (request, new): new only
    when this call created it, so a merged retry writes no second event.
    `bind_call` files one request per distinct call, under the per-session
    pending cap the action holds use."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    before = {r["id"] for r in await db.fetch_all(
        "SELECT id FROM jit_access_requests WHERE status = 'pending' AND session_id = ?", (session_id,)) or []}
    req = await rr.file_request(db, key, tool_name, runtime_kind, session_id, justification=justification(rules),
                                call_fingerprint=call_fingerprint, call_preview=call_preview,
                                held_by=",".join(rules), bind_call=bind_call)
    await CallRulesRepository(db).touch_held(session_id, _stamp(now))
    return req, bool(req) and req.get("id") not in before


# --- decision points --------------------------------------------------------------------


def _strings_of(value: Any, out: List[str], depth: int = 0) -> None:
    if depth > 20:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, Mapping):
        for v in value.values():
            _strings_of(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _strings_of(v, out, depth + 1)


def _input_text(args: Mapping) -> str:
    out: List[str] = []
    _strings_of(args, out)
    return "\n".join(out)


_LOCAL_READS = frozenset({"glob", "ls", "list", "list_directory", "notebookread"})


def _write_paths(args: Mapping, cwd: Optional[str], home: Optional[str]) -> List[Tuple[str, bool]]:
    """(path, inside the working folder) for a file write."""
    out = []
    for raw, _role in _ti.paths_of(args, "write"):
        out.append((raw, _inside(raw, cwd, home)))
    return out


# Shell commands that take text out of the project even without a network
# use the facts layer sees: commits and pushes, GitHub writes, tag messages,
# registry logins.
_OUTBOUND_CMD = re.compile(
    r"\bgit\s+(?:add|commit|push)\b|\bgit\s+tag\b[^;&|]*\s-[a-zA-Z]*[ams]\b|"
    r"\bgh\s+[a-z-]+\s+(?:create|comment|edit|review|upload)\b|\bgh\s+api\b[^;&|]*\s-(?:f|F|-field|-raw-field)\b|"
    r"\b(?:docker|podman|helm|npm|crane|oras)\s+login\b")


def _value_hit(sid: str, tool_name: Any, args: Mapping, cwd: Optional[str], home: Optional[str],
               now: datetime, send: Optional[_Send] = None) -> bool:
    """The call carries a value read from a credential file AND can take it
    out of the machine or the project: a send or possible send, a write
    outside the working folder, a commit, push or GitHub write, an MCP
    tool, a web fetch or search. Purely local commands that contain a value
    are never held (inside the folder a written file is recorded, and a
    later add, commit or send of it counts)."""
    from securevector.app.services import action_rules as ar

    name = str(tool_name or "").strip().lower()
    kind = _ti.file_kind(name)
    if kind in ("read", "search") or name in _LOCAL_READS:
        return False
    if not _VALUES.match(sid, _input_text(args), now):
        return False
    if kind in ("write", "patch"):
        paths = _write_paths(args, cwd, home)
        return not paths or any(not inside for _p, inside in paths)
    if name in _OUTSIDE_FETCH or name.startswith("mcp__"):
        return True
    if name in ar.SHELL_TOOLS:
        command = _ti.command_text(args) or ""
        return bool(send and (send.any or send.seen_hosts)) or bool(_OUTBOUND_CMD.search(command))
    return bool(send and send.any)


_GIT_STAGE = re.compile(r"\bgit\s+(?:add|commit|stash)\b")
_GIT_VERB = re.compile(r"\bgit\s+(add|commit)\s+")
_SEGMENT_SPLIT = re.compile(r"[;&|]")
_ADD_ALL = frozenset({"-A", "--all", "-u", "--update", "."})


def _commit_all(word: str) -> bool:
    """``-a``, ``--all``, or a bundle of short flags holding ``a``."""
    flags = word[1:]
    return word == "--all" or (word[:1] == "-" and flags.isascii() and flags.isalpha() and "a" in flags)


def _git_broad(command: str) -> bool:
    """``git add`` of everything (``-A``, ``--all``, ``-u``, ``--update``,
    ``.``) or ``git commit -a``, in one ``;``/``&``/``|`` segment. A word
    counts when a blank or the end of the command follows it. Each segment
    is split into words once, so the time grows with the length only."""
    segments = _SEGMENT_SPLIT.split(command)
    last = len(segments) - 1
    for i, segment in enumerate(segments):
        seen = set()
        for m in _GIT_VERB.finditer(segment):
            verb = m.group(1)
            if verb in seen:
                continue  # a later one reads a tail of the same words
            seen.add(verb)
            rest = segment[m.end():]
            words = rest.split()
            if words and not (i == last or rest[-1].isspace()):
                words = words[:-1]  # the last word runs into a separator
            if any((w in _ADD_ALL) if verb == "add" else _commit_all(w) for w in words):
                return True
    return False


def _taint_hit(sid: str, tool_name: Any, args: Mapping, send: _Send, now: datetime) -> bool:
    """A file written inside the working folder with a read value is
    staged, committed, or named by a sending command."""
    from securevector.app.services import action_rules as ar

    tainted = _TAINTED.get(sid, now)
    if not tainted or str(tool_name or "").strip().lower() not in ar.SHELL_TOOLS:
        return False
    command = _ti.command_text(args) or ""
    bases = {posixpath.basename(p) for p in tainted}
    names_it = any(_fold(w) in tainted or posixpath.basename(_fold(w)) in bases for w in _words(command))
    if _GIT_STAGE.search(command) and (names_it or _git_broad(command)):
        return True
    return names_it and send.any


async def _fired(db, tool_name: str, runtime_kind: Optional[str], session_id: str, tool_input: Any,
                 cwd: Optional[str], now: datetime, bound: bool = True) -> Tuple[list, _Send, Optional[str]]:
    """The rule ids this call fires, what it sends and the credential
    level that armed the credential rule (None when it did not fire).
    Writes nothing except turning a due pending arm into an arming."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    arms = _arms(await CallRulesRepository(db).get(session_id), now, bound)
    home = _machine_home()
    cwd = cwd or await _cwd_for(db, session_id, now)
    args = _args(tool_input)
    send = _send_info(tool_name, args, cwd, home, runtime_kind)
    carried = bool(arms.cred_level) and (_value_hit(session_id, tool_name, args, cwd, home, now, send) or
                                         _taint_hit(session_id, tool_name, args, send, now))
    if not (arms.cred_level or arms.outside_at is not None or send.any or send.probe_hosts):
        return [], send, None
    remembered = _remembered_env(session_id, now)
    reads = _read_info(tool_name, args, cwd, home, remembered)
    rules = []
    level = _higher(arms.cred_level, reads.level)
    if level:
        # Hosts used before the arming; a read in this same call arms now.
        seen = _seen_before(session_id, arms.cred_at if arms.cred_level else now, now)
        if carried:
            rules.append(RULE_CRED_NET)
        elif level == LEVEL_HOME:
            # Reading a home credential file yourself is the suspicious act,
            # so the tool it belongs to gets no exception for using it afterwards.
            if send.any or _new_probe(send, seen):
                rules.append(RULE_CRED_NET)
        elif _project_send(send, remembered | {_fold(p) for p in reads.env_paths}, seen,
                           bool(_READ_OK.get(session_id, now)) and _VALUES.has(session_id, now),
                           _ti.command_text(args) or ""):
            rules.append(RULE_CRED_NET)
    if arms.outside_at is not None and _outside_reach(send, reads, session_id, arms.outside_at, now):
        rules.append(RULE_OUTSIDE)
    return rules, send, (level if RULE_CRED_NET in rules else None)


async def check_network_detail(db, tool_name: str, runtime_kind: Optional[str], session_id: Optional[str],
                               tool_input: Any = None, *, verified: bool, file: bool,
                               now: Optional[datetime] = None, cwd: Optional[str] = None,
                               terminal: bool = False, trimmed: Optional[bool] = None) -> tuple:
    """A call the Guard allows, checked against the armed rules. Returns
    (rule id or None, request filed): the rule id when the call is held
    (On mode, verified session). `file` is the Guard path: it files the
    request and records the event; without it (check_policy) nothing is
    written. Off writes nothing at all. A session bound to an app task
    records the hosts it used only from calls that carry the task's token.

    The credential rule also reads this call's own input, so a single call
    that reads a credential and sends it counts. Known limit: two calls the
    agent issues together (a read and a send in one turn) can both pass
    before the first one's pending arm is recorded.

    `terminal`: a session the app did not launch (no token, no task bound
    to the id). It follows the agent tool's mode like an app-launched one;
    in On mode its hold files an exact-call request from the terminal pool."""
    from securevector.app.services.policy_check import tool_candidates

    if not session_id:
        return None, False
    now = now or _now()
    bound = await _is_bound(db, session_id)
    may = file and (verified or not bound)
    if may:
        _remember_cwd(session_id, cwd, now)
    rules, send, level = await _fired(db, tool_name, runtime_kind, session_id, tool_input, cwd, now, bound)
    if not rules:
        if may:
            _remember_hosts(session_id, send, now)
        return None, False
    mode = await rules_mode(db, session_id, runtime_kind, rules, level)
    if mode is None:
        if may:
            _remember_hosts(session_id, send, now)
        return None, False
    terminal = bool(terminal) and not verified and not bound
    origin = _th().ORIGIN if terminal else None
    hold = mode == rr.MODE_ACTIVE and (verified or terminal)
    if not file:
        return (rules[0] if hold else None), False
    if hold and terminal:
        from securevector.app.database.repositories.call_rules import CallRulesRepository

        asked = await _th().ask(
            db, session_id=session_id, runtime_kind=runtime_kind, tool_name=tool_name,
            tool_input=tool_input, cwd=cwd, trimmed=trimmed, held_by=",".join(rules),
            justification=justification(rules), rule_title=RULE_NAMES[rules[0]], rule_reason=RULE_WHY[rules[0]])
        await CallRulesRepository(db).touch_held(session_id, _stamp(now))
        if asked.new or not asked.filed:
            await _record(db, session_id, runtime_kind, rules, mode, OUTCOME_HELD, now, origin=origin)
        return rules[0], asked.filed
    if hold:
        cands = tool_candidates(tool_name)
        key = (cands[0] if cands else tool_name).lower()
        fingerprint = rr.call_fingerprint(key, tool_input)
        req, new = await _file(db, key, tool_name, runtime_kind, session_id, rules, now,
                               call_fingerprint=fingerprint,
                               call_preview=rr.call_preview(mask_values(session_id, tool_input)), bind_call=True)
        filed = bool(req) and req.get("call_fingerprint") == fingerprint
        if new or not filed:
            await _record(db, session_id, runtime_kind, rules, mode, OUTCOME_HELD, now)
        return rules[0], filed
    await _record(db, session_id, runtime_kind, rules, mode, _outcome(mode, False), now, origin=origin)
    if may:
        _remember_hosts(session_id, send, now)
    return None, False


def _th():
    from securevector.app.services import terminal_holds

    return terminal_holds


async def check_network(db, tool_name: str, runtime_kind: Optional[str], session_id: Optional[str],
                        tool_input: Any = None, *, verified: bool, file: bool,
                        now: Optional[datetime] = None, cwd: Optional[str] = None) -> Optional[str]:
    """`check_network_detail` without the filed flag."""
    rule, _filed = await check_network_detail(db, tool_name, runtime_kind, session_id, tool_input,
                                              verified=verified, file=file, now=now, cwd=cwd)
    return rule


def mask_values(session_id: Optional[str], value: Any) -> Any:
    """`value` with every kept secret value of the session (any form)
    replaced by "[secret value]", for anything stored or shown."""
    if not session_id or not _VALUES.has(session_id, _now()):
        return value
    if isinstance(value, str):
        return _VALUES.mask(session_id, value)
    if isinstance(value, Mapping):
        return {k: mask_values(session_id, v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_values(session_id, v) for v in value]
    return value


def watching(session_id: Optional[str]) -> bool:
    """The session holds read values or a written file carrying one: every
    call is checked, not only network-capable ones."""
    if not session_id:
        return False
    now = _now()
    return _VALUES.has(session_id, now) or bool(_TAINTED.get(session_id, now))


async def held_rules(db, tool_name: str, runtime_kind: Optional[str], session_id: Optional[str],
                     tool_input: Any = None, *, verified: bool, terminal: bool = False) -> list:
    """The rule ids that would hold this call right now (On mode, verified
    or terminal session), in check_network's order; [] when none would.
    Writes nothing."""
    if not session_id or not (verified or terminal):
        return []
    rules, _send, level = await _fired(db, tool_name, runtime_kind, session_id, tool_input, None, _now(),
                                       bound=verified)
    if not rules:
        return []
    if await rules_mode(db, session_id, runtime_kind, rules, level) != rr.MODE_ACTIVE:
        return []
    return rules


# --- arming from the evaluate call and the after-call row ------------------------------


def _expand(path: str, home: Optional[str]) -> str:
    if home and (path == "~" or path.startswith("~/")):
        return home.rstrip("/") + path[1:]
    return path


async def _arm_cred(db, session_id: str, level: str, at: datetime, env_paths, copies, files,
                    now: datetime) -> Tuple[Optional[str], Optional[str]]:
    """Arm the credential rule at `at`, remember project env copies, and
    read the credential files' values for the value match (at most
    MAX_FILES files per session, off the event loop). An arming that is
    already live at the same or a higher level keeps its first time.
    Returns (the level live before, the arm stamp written or None)."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    for p in list(env_paths or ()) + list(copies or ()):
        _ENV_PATHS.put(session_id, _fold(p), True, now)
    home = _machine_home()
    for path in dict.fromkeys(files or ()):
        full = _expand(path, home)
        done = _FILES_READ.get(session_id, now)
        if full in done or len(done) >= _cv.MAX_FILES:
            continue
        _FILES_READ.put(session_id, full, True, now)
        values = await _cv.read_values_async(full)
        if not values:
            continue
        if level == LEVEL_PROJECT or _project_env_name(path):
            _READ_OK.put(session_id, "project", True, now)
        _VALUES.add(session_id, values, now)
    repo = CallRulesRepository(db)
    live = _arms(await repo.get(session_id), now).cred_level
    if live == LEVEL_HOME or live == level:
        await repo.touch_call(session_id, _stamp(now))
        return live, None
    stamp = _stamp(at)
    await repo.arm(session_id, stamp, cred_level=level)
    await repo.touch_call(session_id, _stamp(now))
    return live, stamp


async def _cancel_arm(db, session_id: str, tool_name: str, args_preview: Optional[str], bound: bool,
                      now: datetime) -> None:
    """An after-call row reports that a call was blocked by something else:
    lift the arming that call made at its evaluate check, when nothing
    armed before it. Never lifts home-level arming of an app-launched
    session."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    items = _items(_RECENT_ARMS, session_id)
    if not items:
        return
    low = str(tool_name or "").strip().lower()
    sig = _sig(_args(args_preview))
    for p in reversed(items):
        if now - p["at"] > CANCEL_WINDOW or p["tool"] != low or (sig and p["sig"] and sig != p["sig"]):
            continue
        with _STATE_LOCK:
            current = _RECENT_ARMS.get(session_id)
            if current is not None and p in current:
                current.remove(p)
        if p["prior"] or (bound and p["level"] == LEVEL_HOME):
            return
        await CallRulesRepository(db).clear_to(session_id, _stamp(now), cred_at=p["stamp"])
        _forget_values(session_id)
        return


def _tool_key(tool_name: Any) -> str:
    from securevector.app.services.policy_check import tool_candidates

    cands = tool_candidates(tool_name)
    return str(cands[0] if cands else tool_name or "").lower()


def _sig(args: Mapping) -> str:
    """The start of a call's main text, to match an after-call row whose
    preview was cut short."""
    for key in ("command", "cmd", "script", "file_path", "filePath", "path", "url", "query"):
        v = args.get(key)
        if isinstance(v, str) and v.strip():
            return " ".join(v.split())[:120]
    return ""


def _held_kind(response: Mapping[str, Any]) -> Tuple[Optional[str], list]:
    rid = str(response.get("rule_id") or "")
    if rid.startswith("sv.action."):
        return "action", [rid]
    if rid in RULE_IDS:
        return "sequence", [rid]
    for rule, text in HOLD_NETWORK.items():
        if response.get("reason") == text:
            return "sequence", [rule]
    return None, []


def _shell_fetch(send: _Send) -> bool:
    return bool(send.fetch_hosts)


def _outside_arrival(sid: str, tool_name: Any, send: _Send, runtime_kind: Optional[str], now: datetime) -> None:
    """Outside content arrived (a web fetch or search, an MCP result, a
    shell fetch): remember when, for the unflagged record."""
    low = str(tool_name or "").strip().lower()
    if low in _OUTSIDE_FETCH or (low.startswith("mcp__") and not _skip(tool_name, runtime_kind)) or \
            _shell_fetch(send):
        _UNFLAGGED.put(sid, "at", True, now, keep_first=True)
    if _shell_fetch(send):
        _SHELL_FETCH.put(sid, "at", True, now)


async def _unflagged_check(db, sid: str, tool_name: Any, runtime_kind: Optional[str], args: Mapping,
                           cwd: Optional[str], home: Optional[str], reads: _Reads, now: datetime) -> None:
    """After unflagged outside content: a reach for a home credential or a
    send to a host not used before the content arrived is recorded once
    (an audit row and a hold row marked as a record, never a block), in
    test mode and On. Data for a later decision."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    hit = _UNFLAGGED.get(sid, now).get("at")
    if not hit:
        return
    at = hit[0]
    if _arms(await CallRulesRepository(db).get(sid), now).outside_at is not None:
        return
    send = _send_info(tool_name, args, cwd, home, runtime_kind)
    seen = _seen_before(sid, at, now)
    reach = reads.level == LEVEL_HOME or _new_probe(send, seen) or (
        send.definite and send.outside_trigger and any(h.lower() not in seen for h in send.hosts))
    if not reach:
        return
    mode = await session_mode(db, sid, runtime_kind)
    if mode is None:
        return
    _UNFLAGGED.drop(sid)
    harness = await _harness(db, sid, runtime_kind)
    try:
        await CustomToolsRepository(db).log_tool_call_audit(
            TOOL_ID, RULE_OUTSIDE, "log_only",
            reason=f"{RULE_NAMES[RULE_OUTSIDE]}: {UNFLAGGED_NOTE}. {RULE_WHY[RULE_OUTSIDE]}.",
            args_preview=f"rule={RULE_OUTSIDE} mode={mode} outcome=unflagged",
            runtime_kind=harness or None, session_id=sid)
        await ResponseRungsRepository(db).record_hold(sid, harness, mode, RULE_OUTSIDE, rr._iso(now),
                                                      outcome="unflagged")
    except Exception:  # noqa: BLE001 - a record never changes a decision
        logger.debug("unflagged record failed", exc_info=True)


def prepare_note(tool_name: Any, tool_input: Any, session_id: Optional[str], cwd: Optional[str],
                 home: Optional[str], runtime_kind: Optional[str] = None,
                 remembered: Optional[set] = None) -> Optional[dict]:
    """The input-sized part of ``after_evaluate`` (what the call reads and
    sends, its fingerprint), worked out ahead in the evaluation's compute
    step so the note in the commit is short writes. None when it cannot be
    worked out ahead (no working folder known yet). ``remembered`` is the
    session's remembered env paths when worked out in another process.
    Never raises."""
    try:
        if not session_id or not tool_name or not cwd:
            return None
        now = _now()
        args = _args(tool_input)
        if remembered is None:
            remembered = _remembered_env(session_id, now)
        return {
            "cwd": cwd, "home": home, "args": args,
            "fp": rr.call_fingerprint(_tool_key(tool_name), tool_input or {}),
            "reads": _read_info(tool_name, args, cwd, home, remembered),
            "send": _send_info(tool_name, args, cwd, home, runtime_kind),
        }
    except Exception:  # noqa: BLE001 - the note works it out itself
        return None


async def after_evaluate(db, tool_name: Optional[str], runtime_kind: Optional[str], session_id: Optional[str],
                         tool_input: Any, cwd: Optional[str], *, verified: bool, response: Mapping[str, Any],
                         started: Optional[datetime] = None, prepared: Optional[dict] = None) -> None:
    """After the evaluate answer. A held or stopped call is remembered (to
    notice it ran if the hook timed out) and never arms. An allowed call
    that reads a credential leaves a pending arm (time = when evaluation
    started), a write inside the working folder that carries a read value
    is recorded, and the unflagged outside-content record is checked. A
    bound session changes nothing from a call without its task's token.
    Never raises."""
    if not session_id or not tool_name:
        return
    try:
        now = _now()
        bound = await _is_bound(db, session_id)
        if bound and not verified:
            return
        if prepared is not None and prepared.get("cwd") != cwd:
            prepared = None
        args = prepared["args"] if prepared else _args(tool_input)
        key = _tool_key(tool_name)
        fp = prepared["fp"] if prepared else rr.call_fingerprint(key, tool_input or {})
        if (response or {}).get("action") == "block":
            kind, rules = _held_kind(response or {})
            if kind:
                _push(_DECIDED, session_id, {"at": now, "key": key, "fp": fp, "sig": _sig(args), "kind": kind,
                                             "rules": rules, "filed": (response or {}).get("request_filed", True)})
            return
        with _STATE_LOCK:
            if session_id in _DECIDED:
                _DECIDED[session_id] = [d for d in _DECIDED[session_id] if d["fp"] != fp]
        _remember_cwd(session_id, cwd, now)
        cwd = cwd or await _cwd_for(db, session_id, now)
        home = _machine_home()
        if prepared and prepared.get("home") != home:
            prepared = None
        reads = prepared["reads"] if prepared else _read_info(tool_name, args, cwd, home,
                                                               _remembered_env(session_id, now))
        if reads.level:
            # Armed at once; an after-call row reporting a block cancels it.
            prior, stamp = await _arm_cred(db, session_id, reads.level, started or now, reads.env_paths,
                                           reads.copies, reads.files, now)
            if stamp:
                _push(_RECENT_ARMS, session_id, {"at": now, "tool": str(tool_name).strip().lower(),
                                                 "sig": _sig(args), "level": reads.level, "prior": prior,
                                                 "stamp": stamp})
        if _VALUES.has(session_id, now) and _ti.file_kind(str(tool_name).strip().lower()) in ("write", "patch") \
                and _VALUES.match(session_id, _input_text(args), now):
            for raw, inside in _write_paths(args, cwd, home):
                if inside:
                    full = raw if raw.startswith(("/", "~")) else posixpath.join(cwd or "", raw)
                    _TAINTED.put(session_id, _fold(_expand(full, home)), True, now)
        send = prepared["send"] if prepared else _send_info(tool_name, args, cwd, home, runtime_kind)
        if _shell_fetch(send):
            _SHELL_FETCH.put(session_id, "at", True, now)
        await _unflagged_check(db, session_id, tool_name, runtime_kind, args, cwd, home, reads, now)
    except Exception:  # noqa: BLE001 - the answer already went out
        logger.debug("after-evaluate note failed", exc_info=True)


async def _ran_after_hold(db, session_id: str, tool_name: str, args_preview: Optional[str],
                          runtime_kind: Optional[str], now: datetime) -> None:
    """An after-call row for a call recorded as held or stopped within
    RAN_MATCH: the hook timed out and the call ran. Close its request,
    mark the hold row, and write one log_only audit row saying so."""
    from securevector.app.database.repositories.custom_tools import CustomToolsRepository
    from securevector.app.database.repositories.response_rungs import ResponseRungsRepository

    items = _items(_DECIDED, session_id)
    if not items:
        return
    key = _tool_key(tool_name)
    args = _args(args_preview)
    fp = rr.call_fingerprint(key, args if args else (args_preview or {}))
    sig = _sig(args)
    match = None
    for d in reversed(items):
        if now - d["at"] <= RAN_MATCH and d["key"] == key and (d["fp"] == fp or (sig and d["sig"] == sig)):
            match = d
            break
    if match is None:
        return
    with _STATE_LOCK:
        current = _DECIDED.get(session_id)
        if current is None or match not in current:
            return          # another thread took it
        current.remove(match)
    rule = match["rules"][0] if match["rules"] else key
    if match["filed"]:
        await db.execute(
            "UPDATE jit_access_requests SET status = 'expired', decided_at = CURRENT_TIMESTAMP, "
            "decided_by = 'timed_out', deny_reason = ? WHERE session_id = ? AND status = 'pending' "
            "AND call_fingerprint = ?",
            (RAN_REASON, session_id, match["fp"]),
        )
    if match["kind"] == "sequence":
        await ResponseRungsRepository(db).mark_hold_outcome(
            session_id, rr._iso(match["at"] - timedelta(seconds=2)), "timed_out", rules=match["rules"])
    title = RULE_NAMES.get(rule) or rule
    try:
        await CustomToolsRepository(db).log_tool_call_audit(
            TOOL_ID if match["kind"] == "sequence" else key, rule, "log_only",
            reason=f"{title}: not held, timed out. {RAN_REASON}",
            args_preview=f"rule={rule} outcome=timed_out", runtime_kind=runtime_kind or None,
            session_id=session_id)
    except Exception:  # noqa: BLE001 - the audit write is best effort
        logger.debug("timed-out audit write failed", exc_info=True)


async def note_call(db, tool_name: Optional[str], session_id: Optional[str], action: Optional[str],
                    args_preview: Optional[str] = None, runtime_kind: Optional[str] = None,
                    now: Optional[datetime] = None, verified: bool = False) -> None:
    """At the call's after-call row: confirm its pending arm, arm the
    credential rule on a real credential read in the preview, remember
    project env copies, note outside content, notice a held call that ran,
    and record a credential read that came while the outside rule was
    armed and was not held. A session end clears the rules.

    A session bound to an app task accepts these changes only from a row
    that carries the task's hook token (`verified`). For a session with no
    binding (a terminal session), a session-end row clears project-level
    arming and the outside rule only: home-level arming there ends by an
    approval, "Not needed", or after 12 hours without a call from that
    session id, so a forged end row cannot lift it. Never raises."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    if not tool_name or not session_id:
        return
    try:
        now = now or _now()
        bound = await _is_bound(db, session_id)
        if bound and not verified:
            return
        if str(tool_name).strip() == "__session_end__":
            # The token is in the agent's environment: a row never lifts
            # home-level arming (the app sees the task exit instead).
            await clear_session(db, session_id, now, home_too=False)
            return
        if action == "block":
            await _cancel_arm(db, session_id, tool_name, args_preview, bound, now)
            return
        if _skip(tool_name, runtime_kind):
            return
        repo = CallRulesRepository(db)
        await _ran_after_hold(db, session_id, tool_name, args_preview, runtime_kind, now)
        await repo.touch_call(session_id, _stamp(now))
        _VALUES.touch(session_id, now)
        cwd = await _cwd_for(db, session_id, now)
        args = _args(args_preview)
        home = _machine_home()
        reads = _read_info(tool_name, args, cwd, home, _remembered_env(session_id, now))
        for p in reads.env_paths + reads.copies:
            _ENV_PATHS.put(session_id, _fold(p), True, now)
        _outside_arrival(session_id, tool_name, _send_info(tool_name, args, cwd, home, runtime_kind),
                         runtime_kind, now)
        if not reads.level:
            return
        arms = _arms(await repo.get(session_id), now, bound)
        # A network-capable call was decided at the egress check.
        if arms.outside_at is not None and not _send_info(tool_name, args, cwd, None, runtime_kind).any:
            mode = await session_mode(db, session_id, runtime_kind)
            if mode is not None:
                await _record(db, session_id, runtime_kind, [RULE_OUTSIDE], mode, _outcome(mode, False), now)
        await _arm_cred(db, session_id, reads.level, now + timedelta(microseconds=1), reads.env_paths,
                        reads.copies, reads.files, now)
    except Exception:  # noqa: BLE001 - the rule state never breaks the audit write
        logger.debug("call rule note failed", exc_info=True)


async def note_incoming(db, session_id: Optional[str], tool_name: Optional[str], runtime_kind: Optional[str],
                        threat_type: Optional[str] = None, now: Optional[datetime] = None) -> None:
    """The after-call scan flagged a tool result as an incoming detection:
    arm the outside rule for a web fetch or search, an MCP tool (never the
    app's own), an injection found in a file read or search, or a shell
    command's output when that command fetched from the network. Other
    command output and other findings in a file (a secret shape) never arm
    it. Never raises."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository
    from securevector.app.services import action_rules as ar

    if not session_id or not tool_name or _skip(tool_name, runtime_kind):
        return
    now = now or _now()
    low = str(tool_name).strip().lower()
    shell_fetch = low in ar.SHELL_TOOLS and bool(_SHELL_FETCH.get(session_id, now))
    if not (low in _OUTSIDE_FETCH or low.startswith("mcp__") or shell_fetch):
        if low not in _FILE_READS or not any(w in str(threat_type or "").lower() for w in _INJECTION_WORDS):
            return
    try:
        await CallRulesRepository(db).arm(session_id, _stamp(now), outside=True)
    except Exception:  # noqa: BLE001 - the scan result stands either way
        logger.debug("call rule outside arming failed", exc_info=True)


def marker_for(session_id: str) -> dict:
    """The Guard marker row for a credential read under the outside rule:
    the credential paths and keys, no tool-novelty check, no grants."""
    return {
        "tool_id": rr.MARKER_ID, "effect": rr.MARKER_EFFECT, "priority": 0, "policy_id": "_call_rule",
        "policy_name": "Call rule", "policy_version": 0, "org_name": "Local",
        "reason": HOLD_CREDENTIAL, "source": rr.MARKER_SOURCE, "session_id": session_id,
        "rule": RULE_OUTSIDE,
        "step_up": {**rr.marker_patterns(), "known_tools": None, "granted": []},
    }


async def marker_row(db, session_id: Optional[str], http_request=None, runtime: Optional[str] = None,
                     verified: Optional[bool] = None) -> Optional[dict]:
    """The marker when the outside rule is armed, the session is in On mode
    and verified; else None. One primary-key read when nothing is armed."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    if not session_id:
        return None
    if RULE_OUTSIDE not in armed(await CallRulesRepository(db).get(session_id), _now()):
        return None
    if await session_mode(db, session_id, runtime) != rr.MODE_ACTIVE:
        return None
    if verified is None:
        from securevector.app.server.routes.egress import _session_binding

        _sid, verified = await _session_binding(http_request, session_id)
    return marker_for(session_id) if verified else None


async def file_marker_hold(db, session_id: Optional[str], tool_id: str, function_name: Optional[str],
                           runtime_kind: Optional[str], *, verified: bool, now: Optional[datetime] = None):
    """The Guard's request for a call the marker held. Returns (handled,
    request): handled when the session is verified and the outside rule is
    armed in On mode. A request joined by a retry writes no second event;
    a hold whose request could not be filed is still recorded."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    if not session_id or not verified or _skip(tool_id, runtime_kind):
        return False, None
    now = now or _now()
    if RULE_OUTSIDE not in armed(await CallRulesRepository(db).get(session_id), now):
        return False, None
    mode = await session_mode(db, session_id, runtime_kind)
    if mode != rr.MODE_ACTIVE:
        return False, None
    req, new = await _file(db, tool_id, function_name, runtime_kind, session_id, [RULE_OUTSIDE], now)
    if new or not req:
        await _record(db, session_id, runtime_kind, [RULE_OUTSIDE], mode, OUTCOME_HELD, now)
    return True, req


async def on_approved(db, request: Optional[Mapping[str, Any]], now: Optional[datetime] = None,
                      duration: Optional[str] = None) -> None:
    """An approved request for a session clears every rule that was armed
    before the request was filed or last joined by a held call, whatever
    filed it (a rule, a step-up, a joined retry). A read after that re-arms.
    Never raises."""
    from securevector.app.database.repositories.call_rules import CallRulesRepository

    try:
        # Only holds (step-up and rule requests); a plain tool request's
        # session id is not checked when it is filed.
        if not request or not request.get("session_id") or request.get("rule_source") != rr.RUNG_SOURCE:
            return
        # "Allow once" lifts one exact call; the armed rules stay armed so
        # the next call is held again.
        if duration == "once":
            return
        sid = request["session_id"]
        repo = CallRulesRepository(db)
        row = await repo.get(sid)
        rules = armed(row, now)
        if not rules:
            return
        marks = [t for t in (rr._parse(request.get("requested_at")), rr._parse(row.get("last_held_at"))) if t]
        if not marks:
            return
        cutoff = max(marks) + timedelta(seconds=1)   # requested_at has whole seconds

        def upto(key):
            at = rr._parse(row.get(key))
            return row.get(key) if at and at <= cutoff else None

        cred_at = upto("cred_read_at") if RULE_CRED_NET in rules else None
        await repo.clear_to(
            sid, _stamp(now or _now()), cred_at=cred_at,
            outside_at=upto("outside_read_at") if RULE_OUTSIDE in rules else None)
        if cred_at:
            _forget_values(sid)
    except Exception:  # noqa: BLE001 - the approval stands either way
        logger.debug("call rule clear failed", exc_info=True)


def why(rules) -> str:
    """The session's Why line for fired rules, plain names first."""
    return ". ".join(RULE_WHY[r] for r in rules if r in RULE_WHY)
