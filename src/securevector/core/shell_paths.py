"""
Text-only path and glob helpers for the shell parser.

Nothing here touches the filesystem or the environment.

About ``home``: callers should pass the real home directory (for example
``os.path.expanduser("~")``) when they know it. With the symbolic default
``"~"``, paths stay in ``~/...`` form, a ``..`` that climbs above ``~`` is kept
and reported as unresolved, and a caller comparing against absolute paths can
use ``home_relative_forms`` to see the ``~/...`` form of ``/Users/<name>/...``,
``/home/<name>/...`` and ``/root/...``.
"""

from __future__ import annotations

import fnmatch
import functools
import re
from typing import List, Optional, Tuple

__all__ = ["glob_could_match", "has_glob", "home_relative_forms", "is_resolved", "resolve_path"]


def expand_home(p: str, home: str) -> str:
    if p == "~" or p.startswith("~/"):
        return home + p[1:]
    for pre in ("${HOME}", "$HOME"):
        if p == pre or p.startswith(pre + "/"):
            return home + p[len(pre):]
    return p


def tilde_user(p: str) -> bool:
    return p.startswith("~") and not (p == "~" or p.startswith("~/"))


def home_form(p: str) -> bool:
    """``~``, ``~/...``, ``$HOME``, ``${HOME}`` and their ``/...`` forms."""
    return p == "~" or p.startswith("~/") or expand_home(p, "\0") != p


def rooted(p: str) -> bool:
    return p.startswith("/") or p == "~" or p.startswith("~/")


def join(base: str, rel: str) -> str:
    return base.rstrip("/") + "/" + rel if base != "/" else "/" + rel


def norm(p: str) -> str:
    """Normalise ``.``, ``..`` and repeated slashes. ``..`` above ``/`` stays
    at ``/``; ``..`` above ``~`` or above the start of a relative path is
    kept, since what it names is not known from the text."""
    if p.startswith("/"):
        root, rest = "/", p[1:]
    elif p == "~" or p.startswith("~/"):
        root, rest = "~", p[2:]
    else:
        root, rest = "", p
    stack: List[str] = []
    for seg in rest.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif root != "/":
                stack.append("..")
            continue
        stack.append(seg)
    body = "/".join(stack)
    if root == "/":
        return "/" + body
    if root == "~":
        return "~/" + body if body else "~"
    return body or "."


def resolve_path(arg: str, simple, *, home: str = "~") -> str:
    """Resolve ``arg`` as a path for the command ``simple``, text only.

    Expands a leading ``~``, ``$HOME`` or ``${HOME}`` to ``home``, joins a
    relative path onto ``simple.cwd`` when that is known, and normalises
    ``.``, ``..`` and repeated slashes. Pass the real home when known; with
    the default ``"~"`` the result stays in ``~/...`` form.

    Returned unresolved (``is_resolved`` is False): a relative path with
    unknown cwd (unchanged), a ``~user`` path, a path with another variable,
    a ``..`` that climbs above ``~`` or above the start of a relative path,
    and any home-relative path after the command line assigned ``HOME``
    (returned in ``$HOME/...`` form)."""
    if not isinstance(arg, str) or not arg:
        return arg if isinstance(arg, str) else ""
    if getattr(simple, "home_changed", False) and home_form(arg):
        return "$HOME" + expand_home(arg, "")
    p = expand_home(arg, home)
    if "$" in p or tilde_user(p):
        return arg
    if not rooted(p):
        cwd = getattr(simple, "cwd", None)
        if not cwd:
            return arg
        base = expand_home(cwd, home)
        if "$" in base or tilde_user(base) or not rooted(base):
            return arg
        p = join(base, p)
    return norm(p)


def is_resolved(path: str) -> bool:
    """True when ``path`` is anchored (absolute or under ``~``), carries no
    unexpanded variable and no ``..`` segment."""
    if not isinstance(path, str) or not path or "$" in path or not rooted(path):
        return False
    return ".." not in path.split("/")


def home_relative_forms(path: str) -> List[str]:
    """``path`` plus its ``~/...`` form when it sits under a usual home
    directory (``/Users/<name>``, ``/home/<name>``, ``/root``, ``/var/root``).
    Lets a caller match ``~/.ssh/id_rsa`` against ``/Users/x/.ssh/id_rsa``
    when the real home is not known."""
    forms = [path]
    if not isinstance(path, str):
        return forms
    for prefix in ("/Users/", "/home/"):
        if path.startswith(prefix):
            name, sep, rest = path[len(prefix):].partition("/")
            if name:
                forms.append("~/" + rest if sep and rest else "~")
            return forms
    for prefix in ("/var/root", "/root"):
        if path == prefix or path.startswith(prefix + "/"):
            rest = path[len(prefix):]
            forms.append("~" + rest if rest not in ("", "/") else "~")
            return forms
    return forms


def has_glob(arg: str) -> bool:
    """True when ``arg`` holds a glob (``*``, ``?``, ``[...]``) or a brace
    expansion (``{a,b}``, ``{1..3}``)."""
    if not isinstance(arg, str):
        return False
    if "*" in arg or "?" in arg:
        return True
    lb = arg.find("[")
    if lb >= 0 and arg.find("]", lb + 1) > lb:
        return True
    open_, seen, prev = False, False, ""
    for ch in arg:
        if ch == "{":
            open_, seen = True, False
        elif ch == "}":
            if open_ and seen:
                return True
            open_ = False
        elif open_ and (ch == "," or (ch == "." and prev == ".")):
            seen = True
        prev = ch
    return False


_NAME_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_NAME_CHARS = _NAME_START | frozenset("0123456789")


def _vars_to_any(text: str) -> str:
    """``text`` with each ``${...}`` and ``$NAME`` written as ``*``. One
    forward scan: an unclosed ``${`` is left as it is, and once no ``}`` is
    left none is searched for again, so the time grows with the length only."""
    out = []
    i, n = 0, len(text)
    closed = True
    while i < n:
        ch = text[i]
        if ch == "$" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "{" and closed:
                j = text.find("}", i + 2)
                if j >= 0:
                    out.append("*")
                    i = j + 1
                    continue
                closed = False
            if nxt in _NAME_START:
                j = i + 2
                while j < n and text[j] in _NAME_CHARS:
                    j += 1
                out.append("*")
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out)


_BRACE_GROUP = re.compile(r"\{[^{}]*\}")
_TEXT_LIMIT = 4096
_PATTERN_LIMIT = 512
_BRACE_LIMIT = 256
_CLASSES = {
    "alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
    "space": " \t\n\r\f\v", "blank": " \t", "xdigit": "0-9a-fA-F", "word": "a-zA-Z0-9_",
}
_GLOB_META = frozenset("*?[]")


def _brace_alternatives(inner: str) -> Optional[List[str]]:
    if "," in inner:
        return inner.split(",")
    a, _, b = inner.partition("..")
    try:
        lo, hi = int(a), int(b)
        if abs(hi - lo) <= _BRACE_LIMIT:
            step = 1 if hi >= lo else -1
            return [str(x) for x in range(lo, hi + step, step)]
    except ValueError:
        if len(a) == 1 and len(b) == 1 and abs(ord(b) - ord(a)) <= _BRACE_LIMIT:
            step = 1 if ord(b) >= ord(a) else -1
            return [chr(x) for x in range(ord(a), ord(b) + step, step)]
    return None


def brace_expand(p: str, limit: int = _BRACE_LIMIT) -> Optional[List[str]]:
    """Brace alternatives of ``p`` (``{a,b}``, ``{1..3}``), or None when there
    would be more than ``limit``."""
    work, done = [p], []
    while work:
        s = work.pop()
        group = None
        j = s.find("}")
        while j >= 0:
            i = s.rfind("{", 0, j)
            if i >= 0 and ("," in s[i + 1:j] or ".." in s[i + 1:j]):
                group = (i, j)
                break
            j = s.find("}", j + 1)
        if group is None:
            done.append(s)
            continue
        i, j = group
        alts = _brace_alternatives(s[i + 1:j]) or ["*"]
        for alt in alts:
            work.append(s[:i] + alt + s[j + 1:])
        if len(work) + len(done) > limit:
            return None
    return done


@functools.lru_cache(maxsize=4096)
def _to_fnmatch(p: str) -> Optional[str]:
    """Shell pattern to an ``fnmatch`` pattern, or None when it uses
    something this translation does not cover."""
    p = p.replace("**/", "*").replace("**", "*")
    out: List[str] = []
    n = len(p)
    last_close = p.rfind("]")
    i = 0
    while i < n:
        c = p[i]
        if c == "\\":
            if i + 1 < n:
                ch = p[i + 1]
                out.append("[" + ch + "]" if ch in _GLOB_META else ch)
                i += 2
            else:
                out.append("\\")
                i += 1
            continue
        if c in "@!+?*" and i + 1 < n and p[i + 1] == "(":
            return None
        if c != "[":
            out.append(c)
            i += 1
            continue
        if last_close <= i:
            # No "]" later in the pattern: every remaining "[" is literal,
            # except an unfinished class, which is left to the caller as unknown.
            if p.startswith(("[:", "[=", "[."), i + 1):
                return None
            out.append("[[]")
            i += 1
            continue
        j = i + 1
        neg = j < n and p[j] in "!^"
        if neg:
            j += 1
        items: List[str] = []
        first = True
        closed = False
        while j < n:
            ch = p[j]
            if ch == "]" and not first:
                closed = True
                break
            if p.startswith("[:", j):
                k = p.find(":]", j + 2)
                if k < 0 or p[j + 2:k] not in _CLASSES:
                    return None
                items.append(_CLASSES[p[j + 2:k]])
                j = k + 2
                first = False
                continue
            if p.startswith("[=", j) or p.startswith("[.", j):
                return None
            if ch == "\\" and j + 1 < n:
                j += 1
                ch = p[j]
            items.append(ch)
            j += 1
            first = False
        if not closed:
            out.append("[[]")
            i += 1
            continue
        body = "".join(items)
        if "]" in body:
            body = "]" + body.replace("]", "")
        if body[:1] in ("!", "^"):
            body = body[1:] + body[0] if len(body) > 1 else body
        if body in ("!", "^") and not neg:
            out.append(body)
        else:
            out.append("[" + ("!" if neg else "") + body + "]")
        i = j + 1
    return "".join(out)


_GLOB_RUN_SPLIT = re.compile(r"\*|\?|\[[^\]]*\]")


@functools.lru_cache(maxsize=256)
def literal_prefilter(patterns: Tuple[str, ...]) -> Optional["re.Pattern"]:
    """A regex that finds, in a path, literal text that any path
    ``glob_could_match`` would match against one of ``patterns`` must contain
    (each pattern's longest literal run, for each brace alternative). A path
    with no hit matches none of them. None when some pattern has no literal
    run or uses something this reading does not cover: then every path
    takes the full comparison."""
    frags = set()
    leads = set()
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern or len(pattern) > _PATTERN_LIMIT or "\\" in pattern:
            return None
        p = _vars_to_any(expand_home(pattern, "~"))
        alts = brace_expand(p)
        if alts is None:
            flat = p
            for _ in range(64):
                nxt = _BRACE_GROUP.sub("*", flat)
                if nxt == flat:
                    break
                flat = nxt
            alts = [flat]
        for alt in alts:
            if _to_fnmatch(alt) is None:
                return None
            runs = _GLOB_RUN_SPLIT.split(alt)
            if runs and len(runs[0]) >= 3 and "[" not in runs[0] and "]" not in runs[0]:
                # A pattern that starts with literal text: a whole-path
                # match starts with it too, which a prefix test checks.
                leads.add(runs[0])
                continue
            best = max(runs, key=len) if runs else ""
            if not best or "[" in best or "]" in best:
                return None
            frags.add(best)
    if not frags and not leads:
        return None
    rx = re.compile("|".join(re.escape(f) for f in sorted(frags, key=len, reverse=True))) if frags else None
    return _Prefilter(tuple(sorted(leads)), rx)


class _Prefilter:
    """``search(text)``: some line of ``text`` (forms of one path, one per
    line) starts with a pattern's leading literal text, or contains another
    pattern's longest literal run. None when neither: no pattern matches."""

    __slots__ = ("leads", "rx")

    def __init__(self, leads: Tuple[str, ...], rx) -> None:
        self.leads = leads
        self.rx = rx

    def search(self, text: str):
        if self.leads and any(line.startswith(self.leads) for line in text.split("\n")):
            return True
        if self.rx is not None and self.rx.search(text):
            return True
        return None


def glob_could_match(pattern: str, path: str) -> bool:
    """True when ``pattern`` (glob, brace or bracket text as found in argv)
    could name ``path``. Both are compared as text after mapping ``$HOME``
    and ``${HOME}`` to ``~``; other variables match anything; ``*`` may cross
    ``/``. Anything the translation does not cover, and any pattern longer
    than 512 characters, returns True. Resolve both with the same ``home``
    first."""
    if not isinstance(pattern, str) or not isinstance(path, str):
        return False
    if len(pattern) > _PATTERN_LIMIT or len(path) > _TEXT_LIMIT:
        return True
    p = _vars_to_any(expand_home(pattern, "~"))
    q = expand_home(path, "~")
    alts = brace_expand(p)
    if alts is None:
        flat = p
        for _ in range(64):
            nxt = _BRACE_GROUP.sub("*", flat)
            if nxt == flat:
                break
            flat = nxt
        alts = [flat]
    for alt in alts:
        translated = _to_fnmatch(alt)
        if translated is None or fnmatch.fnmatchcase(q, translated):
            return True
    return False
