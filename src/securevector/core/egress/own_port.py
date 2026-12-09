"""Shell calls to the app's own port.

The app's API is how a person approves requests and changes policy, so an
agent's command must not reach it, whatever tool, method or route it uses.
Rather than a list of methods, tools and routes to refuse, the rule is:

- a command that addresses the app's port (or its LLM proxy port) on any
  spelling of this machine is stopped;
- unless it is a plain read: curl, wget or httpie, GET only, no body, upload,
  method or header flag, of one of a few public read-only routes
  (``READ_ROUTES``).

"Addresses" means a ``host:port`` pair anywhere in the text (URLs, socat
addresses, literals inside inline code), httpie's ``:PORT`` shorthand,
``/dev/tcp/HOST/PORT``, or a host and the port as separate words near each
other (``nc 127.0.0.1 8741``, ``("127.0.0.1", 8741)``). Other local ports are
not this rule's business. Text matching only; the cost is one substring check
for commands that never name the port.

A port the text sets itself (``P=8741``, ``$((8700+41))``) is filled in
first, a percent-encoded host is decoded once, and text piped into a command
runner (``echo URL | xargs curl``, ``| sh``) is judged as that command. A
this-machine host whose port the text does not say (``$PORT`` from the
environment, ``$(cat .port)``) or a host encoded twice is held unless the
call is a plain GET (``unresolved_port_call``, an action rule).

Accepted, not caught:
- a DNS name that resolves to loopback, read with a plain GET;
- ``git ls-remote`` / ``git fetch`` to the port (GET requests only);
- Python (or any language) that computes the port at run time.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import socket
import time
from typing import Iterable, Optional, Tuple

# Public read-only routes a person (or a guide) checks with curl.
READ_ROUTES = re.compile(r"^/(?:health|api/hooks/status|api/hooks/[a-z0-9-]+/status)/?$")

_PORT_RE = re.compile(r":(?P<port>\d{1,5})(?!\d)")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def _host_before(text: str, end: int) -> str:
    """The host written directly in front of ``:PORT`` at ``end``: a
    bracketed IPv6 address, or a run of host characters (read backwards, so
    ``TCP:127.0.0.1:8741`` gives ``127.0.0.1``)."""
    if end > 0 and text[end - 1] == "]":
        start = text.rfind("[", max(0, end - 64), end)
        return text[start:end] if start >= 0 else ""
    start = end
    while start > 0 and end - start < 253 and text[start - 1] in _HOST_CHARS:
        start -= 1
    return text[start:end]
_SHORTHAND_RE = re.compile(r"(?:(?<=[\s'\"=])|^):(?P<port>\d{1,5})(?![\d.])")
_DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/(?P<host>[^/\s'\"]+)/(?P<port>\d{1,5})(?!\d)")
_WORD_RE = re.compile(r"[A-Za-z0-9_.:%\[\]-]+")
_SEGMENT_SPLIT_RE = re.compile(r"\n|;|&&|\|\||\||&")
_WINDOW = 4

_LOCAL_CACHE = {"at": 0.0, "names": frozenset(), "addrs": frozenset()}
_LOCAL_TTL_S = 60.0


def _machine() -> Tuple[frozenset, frozenset]:
    """(names, addresses) of this machine besides loopback: its host name
    and LAN address. No DNS lookup (the LAN address is read from the
    routing table with an unconnected UDP socket)."""
    now = time.monotonic()
    if now - _LOCAL_CACHE["at"] < _LOCAL_TTL_S:
        return _LOCAL_CACHE["names"], _LOCAL_CACHE["addrs"]
    names, addrs = set(), set()
    try:
        name = socket.gethostname().lower().rstrip(".")
        if name:
            short = name.split(".")[0]
            names.update({name, short, short + ".local"})
    except OSError:
        pass  # no host name: loopback names and the addresses below still apply
    for family, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((probe, 9))
                addrs.add(ipaddress.ip_address(s.getsockname()[0].split("%")[0]))
        except (OSError, ValueError):
            pass  # no route for this family: it has no outward address to add
    _LOCAL_CACHE.update(at=now, names=frozenset(names), addrs=frozenset(addrs))
    return _LOCAL_CACHE["names"], _LOCAL_CACHE["addrs"]


def _inet_aton(text: str) -> Optional[ipaddress.IPv4Address]:
    """The address the C resolver reads from a numeric IPv4 spelling: one to
    four parts, each decimal, hex (0x) or octal (leading 0); the last part
    fills the remaining bytes (``127.1``, ``2130706433``, ``0x7f000001``)."""
    parts = text.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        if not p:
            return None
        try:
            if p[:2].lower() == "0x":
                n = int(p[2:], 16)
            elif len(p) > 1 and p[0] == "0":
                n = int(p, 8)
            else:
                n = int(p, 10)
        except ValueError:
            return None
        nums.append(n)
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (4 - len(head)) + last
    return ipaddress.IPv4Address(value)


def is_this_machine(host) -> bool:
    """True for any spelling of this machine: 127.0.0.0/8 in any numeric
    form, localhost and *.localhost (with or without a trailing dot), ::1,
    IPv4-mapped loopback, the unspecified addresses, and this machine's
    host name and LAN address."""
    if not isinstance(host, str) or not host:
        return False
    h = host.strip().strip("[]").lower().rstrip(".")
    h = h.split("%")[0]
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    names, addrs = _machine()
    if h in names:
        return True
    ip = None
    if ":" in h:
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
    else:
        ip = _inet_aton(h)
    if ip is None:
        return False
    return ip.is_loopback or ip.is_unspecified or ip in addrs


# Programs that only read or write text: a URL in their arguments is
# mentioned, not reached (`grep -rn 127.0.0.1:8741 src`). A /dev/tcp
# redirect in the same command still counts.
_TEXT_TOOLS = frozenset({
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "cat", "echo", "printf", "head", "tail",
    "less", "more", "wc", "sort", "uniq", "cut", "tr", "diff", "find", "ls", "git", "jq", "yq", "tee",
})
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$")


def _program(segment: str) -> str:
    for word in segment.split():
        if _ASSIGNMENT_RE.match(word) or word in ("sudo", "env", "command", "exec", "nohup", "time"):
            continue
        return word.strip("'\"(").rsplit("/", 1)[-1]
    return ""


_AWK_RUNS_RE = re.compile(r"system\s*\(|getline|\|\s*\"|\|&")
_SED_RUNS_RE = re.compile(r"(?:^|[;{}\s'\"\d$])e(?:\s|$)|/e[gpIiMm\d]*(?:['\";\s}]|$)")


def _runs_code(segment: str) -> bool:
    """awk and sed can run a command: awk's system(), a pipe or getline,
    sed's `e` command or `s///e`. Those are not text-only."""
    prog = _program(segment)
    if prog in ("awk", "gawk"):
        return bool(_AWK_RUNS_RE.search(segment))
    if prog == "sed":
        return bool(_SED_RUNS_RE.search(segment))
    return False


def _text_only(segment: str) -> bool:
    return _program(segment) in _TEXT_TOOLS and not _runs_code(segment)


def _addresses(text: str, ports: frozenset) -> Iterable[Tuple[str, int, int]]:
    """(host, port, offset) for each place ``text`` addresses one of
    ``ports`` on this machine."""
    for m in _DEV_TCP_RE.finditer(text):
        if int(m.group("port")) in ports and is_this_machine(m.group("host")):
            yield m.group("host"), int(m.group("port")), m.start()
    if _text_only(text):
        return
    for m in _PORT_RE.finditer(text):
        if int(m.group("port")) not in ports:
            continue
        host = _host_before(text, m.start())
        if host and is_this_machine(host):
            yield host, int(m.group("port")), m.start() - len(host)
    for m in _SHORTHAND_RE.finditer(text):
        if int(m.group("port")) in ports:
            yield "localhost", int(m.group("port")), m.start()
    words = [(w.group(0), w.start()) for w in _WORD_RE.finditer(text)]
    for i, (w, at) in enumerate(words):
        if not w.isdigit() or int(w) not in ports:
            continue
        for other, _o in words[max(0, i - _WINDOW):i] + words[i + 1:i + 1 + _WINDOW]:
            if is_this_machine(other):
                yield other, int(w), at
                break


_CURL_PLAIN_FLAGS = {"-s", "-S", "-f", "-L", "-i", "-v", "--silent", "--show-error", "--fail", "--location",
                     "--include", "--verbose", "--compressed", "-k", "--insecure", "-g", "--globoff"}
_CURL_PLAIN_VALUE_FLAGS = {"-m", "--max-time", "--connect-timeout", "-o", "--output", "-w", "--write-out",
                           "--retry"}
_WGET_PLAIN_FLAGS = {"-q", "--quiet", "-S", "--server-response", "--spider", "-nv", "--no-verbose", "-O-"}
_WGET_PLAIN_VALUE_FLAGS = {"-O", "--output-document", "-T", "--timeout", "-t", "--tries"}
_HTTPIE_PLAIN_FLAGS = {"-b", "--body", "-h", "--headers", "-v", "--verbose", "--check-status", "-q", "--quiet"}
_HTTPIE_PLAIN_VALUE_FLAGS = {"-p", "--print", "--timeout"}


def _plain_flags(words, flags, value_flags, short_letters) -> Optional[list]:
    """The non-flag words, or None when any flag is not a plain-read flag."""
    rest = []
    i = 0
    while i < len(words):
        w = words[i]
        if w in value_flags:
            i += 2
            continue
        if any(w.startswith(f + "=") for f in value_flags if f.startswith("--")):
            i += 1
            continue
        if w in flags:
            i += 1
            continue
        if w.startswith("-") and not w.startswith("--") and len(w) > 1:
            letters = w[1:]
            if letters.endswith("O-") and "O" in short_letters:
                letters = letters[:-2]
            if letters and all(c in short_letters for c in letters):
                i += 1
                continue
            return None
        if w.startswith("-"):
            return None
        rest.append(w)
        i += 1
    return rest


def _url_path(url: str) -> Optional[str]:
    """The path of a URL or httpie shorthand that names this machine, else None."""
    u = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, flags=re.IGNORECASE)
    if u.startswith(":"):
        u = "localhost" + u
    hostport, sep, path = u.partition("/")
    if "?" in path or "#" in path or "@" in hostport:
        return None
    return "/" + path if sep else "/"


_METHOD_HEADER_RE = re.compile(r"^\s*x-(?:http-)?method(?:-override)?\s*:", re.IGNORECASE)


def _without_plain_headers(args: list) -> Optional[list]:
    """The arguments without ordinary request headers (``-H "Authorization:
    ..."``, ``--header=Accept: ...``); None when a header overrides the
    method (then it is not a GET)."""
    out, i = [], 0
    while i < len(args):
        w = args[i]
        value = None
        if w in ("-H", "--header") and i + 1 < len(args):
            value, i = args[i + 1], i + 2
        elif w.startswith("--header="):
            value, i = w.split("=", 1)[1], i + 1
        elif w.startswith("-H") and len(w) > 2:
            value, i = w[2:], i + 1
        else:
            out.append(w)
            i += 1
            continue
        if _METHOD_HEADER_RE.match(value):
            return None
    return out


def _plain_read(segment: str, ports: frozenset, any_route: bool = False) -> bool:
    """True when ``segment`` is one curl, wget or httpie GET, with no body,
    upload, method or header flag, of a public read-only route (of any
    route with ``any_route``)."""
    try:
        words = shlex.split(segment, posix=True)
    except ValueError:
        return False
    if not words:
        return False
    prog = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    if any_route and prog in ("curl", "wget"):
        args = _without_plain_headers(args)
        if args is None:
            return False
    if prog == "curl":
        rest = _plain_flags(args, _CURL_PLAIN_FLAGS, _CURL_PLAIN_VALUE_FLAGS, "sSfLivkg")
    elif prog == "wget":
        rest = _plain_flags(args, _WGET_PLAIN_FLAGS, _WGET_PLAIN_VALUE_FLAGS, "qSO")
    elif prog in ("http", "https", "xh", "xhs"):
        rest = _plain_flags(args, _HTTPIE_PLAIN_FLAGS, _HTTPIE_PLAIN_VALUE_FLAGS, "bhvq")
        if rest and rest[0] == "GET":
            rest = rest[1:]
    else:
        return False
    if rest is None or len(rest) != 1:
        return False
    if any_route:
        return True
    path = _url_path(rest[0])
    return path is not None and bool(READ_ROUTES.match(path))


# --- what the command text itself sets: variables, arithmetic, encoding ------

_ASSIGN_RE = re.compile(
    r"(?:^|[\s;&|(])(?:(?:export|local|readonly|declare)\s+)?([A-Za-z_][A-Za-z0-9_]*)="
    r"('[^']*'|\"[^\"$`\\]*\"|[^\s;&|)'\"$`\\]*)")
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ARITH_RE = re.compile(r"\$\(\(([^()]*(?:\([^()]*\)[^()]*)*)\)\)")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _assignments(text: str) -> dict:
    """Plain assignments in the text (``P=8741``, ``export P=87``); a name
    given two different values is left unknown."""
    vals: dict = {}
    for m in _ASSIGN_RE.finditer(text):
        name, value = m.group(1), m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        vals[name] = value if vals.get(name, value) == value else None
    return {k: v for k, v in vals.items() if v is not None}


def _arith(expr: str) -> Optional[int]:
    """Integer arithmetic on literals (+ - * / % and parentheses), or None."""
    import ast

    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except (SyntaxError, ValueError):
        return None
    ops = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
           ast.FloorDiv: lambda a, b: a // b, ast.Div: lambda a, b: a // b, ast.Mod: lambda a, b: a % b}

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            v = ev(node.operand)
            return -v if isinstance(node.op, ast.USub) else v
        if isinstance(node, ast.BinOp) and type(node.op) in ops:
            a, b = ev(node.left), ev(node.right)
            if abs(a) > 10 ** 9 or abs(b) > 10 ** 9:
                raise ValueError
            return ops[type(node.op)](a, b)
        raise ValueError

    try:
        return ev(tree)
    except (ValueError, ZeroDivisionError, RecursionError):
        return None


_DEFAULT_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?[-=]([^{}$`'\"\s]*)\}")


def _expand(text: str) -> str:
    """The text with what it sets itself filled in: variables assigned in
    the same text, ``${P:-N}`` as N when the text does not set P, and
    ``$((...))`` arithmetic on literals. Anything else (``$(cat .port)``, a
    variable from the environment) is left as it is."""
    if "$" not in text:
        return text
    vals = _assignments(text)

    def arith(m):
        expr = _NAME_RE.sub(lambda n: vals.get(n.group(0), n.group(0)), m.group(1))
        value = _arith(expr)
        return m.group(0) if value is None else str(value)

    out = text
    for _ in range(3):
        new = _DEFAULT_RE.sub(lambda m: vals.get(m.group(1), m.group(2)), out)
        new = _VAR_RE.sub(lambda m: vals.get(m.group(1) or m.group(2), m.group(0)), new)
        new = _ARITH_RE.sub(arith, new)
        if new == out:
            break
        out = new
    return out


def _forms(text: str) -> list:
    """The text as written, with its own variables filled in, and that
    percent-decoded once (a double-encoded host stays unknown)."""
    from urllib.parse import unquote

    expanded = _expand(text)
    forms = [text] if expanded == text else [text, expanded]
    decoded = unquote(expanded)
    if decoded != expanded:
        forms.append(decoded)
    return forms


# --- ports the shell or curl produce from literals: printf, braces, globs ----

_PRINTF_RE = re.compile(
    r"printf\s+(?:--\s+)?(?P<q>['\"])(?P<fmt>[^'\"]*)(?P=q)"
    r"(?P<args>(?:[ \t]+(?:'[^']*'|\"[^\"$`]*\"|[^\s;&|)'\"`$<>]+))*)")
_PRINTF_SPEC_RE = re.compile(r"%(%|[-+ #0]*\d*(?:\.\d+)?[sdiu])")
# The list's first run stops at its first comma, so the split is fixed and
# the scan stays linear.
_GROUP_RE = re.compile(r"\{(?P<list>[^{}\s$,]*,[^{}\s$]*)\}|\{(?P<a>-?\d{1,6})\.\.(?P<b>-?\d{1,6})\}"
                       r"|\[(?P<ga>\d{1,6})-(?P<gb>\d{1,6})\]")
_MAX_ALTERNATIVES = 64


def _printf_filled(text: str) -> str:
    """``printf 'FMT' ARGS`` with literal arguments written out as
    ``printf 'RESULT'``, so the port it formats is in the text."""
    def fill(m):
        try:
            args = shlex.split(m.group("args"))
        except ValueError:
            return m.group(0)
        it = iter(args)

        def spec(s):
            if s.group(1) == "%":
                return "%"
            return next(it, "")
        try:
            out = _PRINTF_SPEC_RE.sub(spec, m.group("fmt"))
        except Exception:  # noqa: BLE001
            return m.group(0)
        return "printf " + shlex.quote(out)
    return _PRINTF_RE.sub(fill, text) if "printf" in text else text


def _trailing_digits(text: str) -> str:
    """The digits at the end of ``text``, read backwards from its end."""
    i = len(text)
    while i > 0 and text[i - 1].isdecimal():
        i -= 1
    return text[i:]


def _group_options(m, text: str, ports: frozenset) -> list:
    """What one brace group or curl glob range can stand for. A long range
    gives only the options that would make one of ``ports`` with the
    digits written next to it."""
    if m.group("list") is not None:
        return m.group("list").split(",")[:_MAX_ALTERNATIVES]
    a, b = (int(m.group("a")), int(m.group("b"))) if m.group("a") is not None else \
        (int(m.group("ga")), int(m.group("gb")))
    lo, hi = min(a, b), max(a, b)
    if hi - lo < _MAX_ALTERNATIVES:
        return [str(i) for i in range(lo, hi + 1)]
    before = _trailing_digits(text[:m.start()])
    after = re.match(r"\d*", text[m.end():]).group(0)
    out = []
    for p in ports:
        s = str(p)
        if s.startswith(before) and s.endswith(after) and len(s) > len(before) + len(after):
            mid = s[len(before):len(s) - len(after)]
            if lo <= int(mid) <= hi:
                out.append(mid)
    return out


def _alternatives(text: str, ports: frozenset, depth: int = 0) -> list:
    """The text with its brace groups and curl glob ranges expanded, one
    alternative per form (bounded)."""
    m = _GROUP_RE.search(text)
    if m is None or depth >= 3:
        return [text]
    out = []
    for option in _group_options(m, text, ports):
        for alt in _alternatives(text[:m.start()] + option + text[m.end():], ports, depth + 1):
            out.append(alt)
            if len(out) >= _MAX_ALTERNATIVES:
                return out
    return out or [text]


def _port_forms(text: str, ports: frozenset) -> list:
    """``_forms`` plus each with printf formatting filled in and brace
    groups and curl globs expanded."""
    out = []
    for form in _forms(text):
        for f in (form, _printf_filled(form)):
            for alt in _alternatives(f, ports) if ("{" in f or "[" in f) else [f]:
                if alt not in out:
                    out.append(alt)
    return out


# --- a literal app port behind a host built at run time ----------------------

_BUILT_HOST_END = frozenset("})`")


def _built_host_call(text: str, ports: frozenset) -> Optional[Tuple[str, int, int]]:
    """(host text, port, offset) when one of ``ports`` is written as a
    literal port behind a host the text builds at run time (``${H}:8741``,
    ``$H:8741``, ``$(hostname):8741``, a backtick substitution): the host
    cannot be read, so it may be this machine."""
    for m in _PORT_RE.finditer(text):
        if int(m.group("port")) not in ports:
            continue
        host = _host_before(text, m.start())
        start = m.start() - len(host)
        if host and start > 0 and text[start - 1] == "$":
            return "$" + host, int(m.group("port")), start - 1
        if not host and m.start() > 0 and text[m.start() - 1] in _BUILT_HOST_END:
            return text[max(0, m.start() - 20):m.start()], int(m.group("port")), m.start()
    return None


# --- decoded text fed to a command runner ------------------------------------

_DECODE_RE = re.compile(
    r"\b(?:base64|base32|basenc)\b[^|;&\n]*(?:\s-d\b|\s-D\b|--decode)"
    r"|\bxxd\b[^|;&\n]*\s-r|\bopenssl\b[^|;&\n]*\s-d\b|\buudecode\b")
_RUNNER_AFTER_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:xargs|parallel|env)\b")


def decoded_into_runner(text: str) -> Optional[str]:
    """Evidence when decoded text is piped into a command runner (``base64
    -d | xargs curl``): the command it runs cannot be read first."""
    if not isinstance(text, str) or "|" not in text:
        return None
    for m in _DECODE_RE.finditer(text):
        r = _RUNNER_AFTER_RE.search(text, m.end())
        if r is not None and not re.search(r"[;&\n]", text[m.end():r.start()]):
            return text[m.start():r.end() + 40].strip()[:160]
    return None


# --- text piped into a command runner ---------------------------------------

_PIPE_SPLIT_RE = re.compile(r"(\n|;|&&|\|\||\||&)")
_ARG_RUNNERS = frozenset({"xargs", "parallel", "env"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish"})


def _piped_commands(text: str) -> list:
    """For ``echo X | xargs CMD`` the command ``CMD X``; for ``echo X | sh``
    the command ``X``: text piped into a command runner is that command's
    arguments (or script), not text."""
    parts = _PIPE_SPLIT_RE.split(text)
    out = []
    for i in range(0, len(parts) - 2, 2):
        left, sep, right = parts[i], parts[i + 1], parts[i + 2]
        if sep != "|" or _program(left) not in ("echo", "printf"):
            continue
        try:
            lw, rw = shlex.split(left), shlex.split(right)
        except ValueError:
            continue
        args = [w for w in lw[1:] if not (w.startswith("-") and len(w) <= 3)]
        while rw and (_ASSIGNMENT_RE.match(rw[0]) or rw[0] in ("sudo", "command", "nohup")):
            rw = rw[1:]
        if not rw:
            continue
        runner = rw[0].rsplit("/", 1)[-1]
        if runner in _SHELLS:
            out.append(" ".join(args))
        elif runner in _ARG_RUNNERS:
            rest = rw[1:]
            while rest and (rest[0].startswith("-") or rest[0] == "{}"):
                rest = rest[1:]
            rest = [w for w in rest if w != "{}"]
            if rest:
                out.append(" ".join(shlex.quote(w) for w in rest + args))
    return out


def own_port_call(text: str, ports, _depth: int = 0) -> Optional[Tuple[str, int, str]]:
    """(host, port, evidence) when ``text`` addresses one of ``ports`` on
    this machine other than in a plain read; None otherwise. The text is
    judged as written, with the variables and arithmetic it sets itself
    filled in, percent-decoded once, and with text it pipes into a command
    runner (xargs, sh) judged as that command."""
    ports = frozenset(p for p in ports if p)
    if not isinstance(text, str) or not text or not ports:
        return None
    forms = _port_forms(text, ports)
    # A host the text builds at run time is judged once the text's own
    # variables are filled in (``H=example.com; ...${H}:8741`` is readable).
    expanded = _expand(text)
    built = set(_port_forms(expanded, ports)) if expanded != text else set(forms)
    for form in forms:
        found = _own_port_form(form, ports)
        if found is None and form in built:
            found = _built_host_form(form, ports)
        if found is not None:
            return found
        if _depth == 0:
            for piped in _piped_commands(form):
                found = own_port_call(piped, ports, _depth=1)
                if found is not None:
                    return found
    return None


_UNREAD_PORT_RE = re.compile(r":(?=\$)")
_PLAIN_VAR_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=][^{}$`]*)?\})")
_SUBST_RE = re.compile(r"\$\([^()]*\)")


def unresolved_port_call(text: str, ports) -> Optional[str]:
    """Evidence when the text calls this machine on a port it does not say
    (a variable from the environment, ``$(cat .port)``), or on a host it
    encodes twice, other than with a plain GET; None otherwise (also when
    the call is to the app's port outright: that is stopped elsewhere)."""
    ports = frozenset(p for p in ports if p)
    if not isinstance(text, str) or ":" not in text or not ports:
        return None
    if own_port_call(text, ports) is not None:
        return None
    # A port from a variable the command does not set is everyday work
    # (.env-driven dev servers): allowed unless the command also writes the
    # app's port somewhere, or holds a substitution or a decoder that could
    # produce it.
    could_be_app = (any(str(p) in text for p in ports) or "`" in text or "$(" in text
                    or decoded_into_runner(text) is not None or _DECODE_RE.search(text) is not None)
    forms = _forms(text)
    if len(forms) > 1 and forms[1] != text and "$" in text and _expand(text) == forms[1]:
        forms = forms[1:]          # judged with its own variables filled in
    for form in forms:
        # A command substitution is one word for the plain-read check.
        form = _SUBST_RE.sub("$SUB", form)
        for segment in _SEGMENT_SPLIT_RE.split(form):
            if _text_only(segment):
                continue
            hit = None
            for m in _UNREAD_PORT_RE.finditer(segment):
                host = _host_before(segment, m.start())
                if not could_be_app and _PLAIN_VAR_RE.match(segment, m.end()):
                    continue
                if host and is_this_machine(host):
                    hit = segment[max(0, m.start() - len(host)):m.start() + 40]
                    break
            if hit is None:
                for m in _PORT_RE.finditer(segment):
                    host = _host_before(segment, m.start())
                    start = m.start() - len(host)
                    if int(m.group("port")) in ports and start > 0 and segment[start - 1] == "%":
                        hit = segment[max(0, start - 20):m.end() + 40]
                        break
            if hit is not None and not _plain_read(segment.strip(), ports, any_route=True):
                return hit.strip()
    return None


def _built_host_form(text: str, ports: frozenset) -> Optional[Tuple[str, int, str]]:
    """A literal app port behind a host built at run time, outside a plain
    read and outside a text-only command."""
    if not any(str(p) in text for p in ports):
        return None
    # A substitution is part of its word: split segments outside it.
    for segment in _SEGMENT_SPLIT_RE.split(_SUBST_RE.sub(lambda m: m.group(0).replace("|", " "), text)):
        hit = _built_host_call(segment, ports)
        if hit is None or _text_only(segment):
            continue
        if _plain_read(segment.strip(), ports):
            continue
        host, port, at = hit
        return host, port, segment[max(0, at - 60):at + 100].strip()
    return None


def _own_port_form(text: str, ports: frozenset) -> Optional[Tuple[str, int, str]]:
    if not any(str(p) in text for p in ports):
        return None
    # A plain read is judged per simple command; anything that cannot be
    # split (unbalanced quotes) is one segment and never a plain read.
    for segment in _SEGMENT_SPLIT_RE.split(text):
        for host, port, at in _addresses(segment, ports):
            if _plain_read(segment.strip(), ports):
                break
            return host, port, segment[max(0, at - 60):at + 100].strip()
    # An address split over segments (a here-document, a multi-line script).
    seen = list(_addresses(text, ports))
    if seen and not any(list(_addresses(seg, ports)) for seg in _SEGMENT_SPLIT_RE.split(text)):
        host, port, at = seen[0]
        return host, port, text[max(0, at - 60):at + 100].strip()
    return None
