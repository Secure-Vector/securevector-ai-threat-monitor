"""
Plain facts about one shell command, built on the shared shell parser.

``facts`` answers "what does this command do": which paths it reads, lists,
writes and deletes, what it sends or fetches over the network, whether
downloaded text reaches a shell as code, which git refs it pushes, what it
publishes, which environment variables it prints, and whether it runs code,
remotely or with raised privilege. It holds no policy: no list of sensitive
paths and no allow or deny decision. Callers bring their own patterns and use
``path_matches``, ``words_match`` and ``under`` to compare.

The parser's caller rules are applied here once:

1. An incomplete parse is unknown (``known=False``); ``words`` then holds the
   brace-expanded ``flat_words`` so a caller can still look for sensitive
   words.
2. A command whose name is dynamic after a downloader, or reached through
   ``-c`` or ``eval``, is unknown.
3. A shell reading code from a pipe it cannot see is reported through
   ``download_to_shell`` (``yes`` or ``unknown``).
4. Paths come from argv, ``redirects`` and ``group_redirects``, resolved with
   ``resolve_path`` and the real home; ``of=``, ``if=`` and ``--opt=``
   prefixes are stripped; ``/dev/tcp`` and ``/dev/udp`` are network.
5. Copy destinations are writes, copy sources are reads, and a later read of
   a copy is also reported as a read of its source.
6. A changed ``HOME`` leaves home paths unresolved and makes the command
   unknown, as does a change to a variable that runs code in a later shell.
7. ``runs_code`` reasons are listed in ``code`` with a ``routine`` flag.
8. ``hash -p``, ``enable -f``, ``toybox`` and a leading ``=`` are unknown.
9. Facts found inside a container or on another host carry ``remote=True``.

Text only and never raises: any internal failure returns ``known=False``.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from securevector.core.shell_parse import (
    ROUTINE_CODE_REASONS,
    Simple,
    flat_words,
    parse,
)
from securevector.core.shell_paths import (
    literal_prefilter,
    brace_expand,
    expand_home,
    glob_could_match,
    has_glob,
    home_relative_forms,
    is_resolved,
    norm,
    resolve_path,
    rooted,
)

__all__ = [
    "CodeUse",
    "CommandFacts",
    "GitPush",
    "NetUse",
    "PathUse",
    "facts",
    "path_matches",
    "under",
    "words_match",
]


# --- public data ------------------------------------------------------------------


@dataclass
class PathUse:
    """One path a command touches. ``path`` is resolved text (``~``-relative
    or absolute) when ``resolved``; otherwise the text as far as it could be
    resolved. ``raw`` is the argument as written (after stripping an option
    prefix). ``how`` is one of ``arg``, ``redirect``, ``copy_source``,
    ``copy_dest``, ``in_place_edit``, ``tee``, ``dd``, ``archive``,
    ``listing``. ``note`` explains a derived use (a read through a copy)."""

    path: str
    resolved: bool
    pattern: bool
    how: str
    command: str = ""
    span: Tuple[int, int] = (0, 0)
    recursive: bool = False
    append: bool = False
    raw: str = ""
    note: str = ""
    remote: bool = False


@dataclass
class NetUse:
    """Network use by one command. ``direction``: ``send``, ``fetch``,
    ``both``, ``unknown``. ``certainty``: ``yes`` or ``possible``. ``hosts``
    holds plain host names only; ``[]`` when they are dynamic or not named."""

    tool: str
    direction: str
    hosts: List[str]
    certainty: str
    command: str = ""
    span: Tuple[int, int] = (0, 0)
    remote: bool = False


@dataclass
class CodeUse:
    reason: str
    routine: bool
    command: str = ""
    span: Tuple[int, int] = (0, 0)
    remote: bool = False


@dataclass
class GitPush:
    remote: Optional[str]
    refs: List[str]
    force: bool = False
    force_with_lease: bool = False
    delete: bool = False
    all_or_mirror: bool = False
    inline_url: bool = False
    span: Tuple[int, int] = (0, 0)
    on_remote_host: bool = False
    # A ``-c remote.*``, ``push.*`` or ``url.*.(push)insteadOf`` setting (or a
    # GIT_CONFIG_* variable) changes where or what this push sends.
    config_override: bool = False


@dataclass
class CommandFacts:
    """``words`` always holds the brace-expanded ``flat_words`` of the whole
    command. It is the last line of defence: a rule can look for sensitive
    words in any command, whatever the structured facts say. A ``PathUse``
    with ``path="*"`` and ``how="dynamic"`` means the command takes operands
    from a source the text does not show (xargs, a pipe read into a variable,
    an unset variable, a substitution); it matches every pattern."""

    known: bool = True
    unknown_reasons: List[str] = field(default_factory=list)
    words: List[str] = field(default_factory=list)
    reads: List[PathUse] = field(default_factory=list)
    listings: List[PathUse] = field(default_factory=list)
    writes: List[PathUse] = field(default_factory=list)
    deletes: List[PathUse] = field(default_factory=list)
    network: List[NetUse] = field(default_factory=list)
    download_to_shell: str = "no"
    downloaded_then_run: List[str] = field(default_factory=list)
    git_pushes: List[GitPush] = field(default_factory=list)
    publishes: List[str] = field(default_factory=list)
    persistence: bool = False
    code: List[CodeUse] = field(default_factory=list)
    env_reads: List[str] = field(default_factory=list)
    remote: bool = False
    privileged: bool = False


# --- tables -----------------------------------------------------------------------

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "yash", "fish", "csh", "tcsh"})
_INTERP = frozenset({"python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "perl", "ruby", "php",
                     "lua", "deno", "bun", "pwsh", "powershell", "rscript", "osascript", "tclsh", "irb"})
_SOURCE = frozenset({"source", "."})
_FETCHERS = frozenset({"curl", "wget", "http", "https", "xh", "xhs", "aria2c", "fetch", "nc", "ncat", "netcat",
                       "socat", "telnet", "websocat", "wscat", "lwp-request", "lwp-download"})
_PASS = frozenset({"tee", "cat"})
_PRIV = frozenset({"sudo", "doas", "su", "pkexec", "run0"})
_DEV_SKIP = frozenset({"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty", "-"})
_ENV_CODE_VARS = frozenset({"PROMPT_COMMAND", "BASH_ENV", "ENV", "ZDOTDIR"})
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"})
_FETCH_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_NET_MARKERS = ("http://", "https://", "ftp://", "ws://", "wss://", "socket", "requests", "urllib", "httpx",
                "aiohttp", "fetch(", "net.", "http.", "net::", "lwp", "open-uri", "xmlhttprequest", "curl",
                "wget")
_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_WHOLE_VAR = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(/.*)?$")
_EXT_RE = re.compile(r"^[\w.+-]*\.[A-Za-z0-9]{1,8}$")
_REMOTE_SPEC = re.compile(r"^(?:[^@/:\s]+@)?(\[[^\]]+\]|[^/:@\s]+):(.*)$")
_HOST_OK = re.compile(r"^[A-Za-z0-9._\-\[\]:]+$")
_DNS_TYPES = frozenset({"a", "aaaa", "mx", "txt", "any", "ns", "soa", "cname", "ptr", "srv", "caa", "ds",
                        "dnskey", "https", "svcb", "in", "ch", "axfr", "ixfr"})

# Commands that name no file in their arguments.
_NO_PATH = frozenset({
    "echo", "printf", "print", "export", "unset", "set", "cd", "pushd", "popd", "true", "false", ":", "sleep",
    "kill", "pkill", "killall", "pgrep", "which", "type", "command", "hash", "alias", "unalias", "exit",
    "return", "wait", "jobs", "fg", "bg", "read", "shift", "local", "declare", "typeset", "readonly", "date",
    "seq", "yes", "basename", "dirname", "uname", "whoami", "id", "hostname", "history", "umask", "ulimit",
    "trap", "env", "printenv", "nohup", "time", "let", "eval", "exec", "getopts", "break", "continue", "tput",
    "clear", "ps", "tr", "npm", "yarn", "pnpm", "npx", "cargo", "gem", "poetry", "uv", "twine", "watch",
    "compgen", "enable", "builtin", "test", "[", "]]", "[[",
})

# Commands that read the content of their file operands: short options taking
# an argument, long options taking an argument, options whose value is read,
# options whose value is written.
_R = Tuple[str, frozenset, frozenset, frozenset]


def _t(short: str = "", long: Iterable[str] = (), reads: Iterable[str] = (), writes: Iterable[str] = ()) -> _R:
    return (short, frozenset(long), frozenset(reads), frozenset(writes))


_SIMPLE_READ: Dict[str, _R] = {
    "cat": _t(), "tac": _t("s", {"separator"}), "nl": _t("bdfhilnsvw"), "more": _t(),
    "less": _t("ohjkpPtTxyzb", {"log-file"}, writes={"-o", "--log-file"}),
    "bat": _t("lHrm", {"language", "highlight-line", "line-range", "map-syntax", "theme", "style", "tabs",
                       "wrap", "terminal-width", "color", "paging", "pager", "decorations"}),
    "head": _t("nc", {"lines", "bytes"}), "tail": _t("ncs", {"lines", "bytes", "sleep-interval", "pid"}),
    "strings": _t("ntTe", {"bytes", "target", "encoding", "radix"}), "xxd": _t("cglson"),
    "hexdump": _t("efns", reads={"-f"}), "od": _t("AjNt"),
    "base64": _t("bwio", {"wrap", "input", "output", "break"}, reads={"-i", "--input"},
                 writes={"-o", "--output"}),
    "cut": _t("dfcb", {"delimiter", "fields", "characters", "bytes", "output-delimiter"}),
    "sort": _t("oktTS", {"output", "key", "field-separator", "temporary-directory", "buffer-size", "parallel",
                         "files0-from", "random-source", "batch-size", "compress-program"},
               reads={"--files0-from", "--random-source"}, writes={"-o", "--output"}),
    "uniq": _t("fsw", {"skip-fields", "skip-chars", "check-chars", "all-repeated", "group"}),
    "wc": _t("", {"files0-from"}, reads={"--files0-from"}),
    "diff": _t("UCLIxXFSDW", {"unified", "context", "label", "ignore-matching-lines", "exclude",
                              "exclude-from", "starting-file", "width", "line-format", "from-file", "to-file"},
               reads={"-X", "--exclude-from", "--from-file", "--to-file"}),
    "cmp": _t("in", {"ignore-initial", "bytes"}),
    "md5sum": _t(), "sha1sum": _t(), "sha224sum": _t(), "sha256sum": _t(), "sha384sum": _t(),
    "sha512sum": _t(), "b2sum": _t(), "shasum": _t("a", {"algorithm"}), "md5": _t("s"), "cksum": _t("a"),
    "sum": _t(), "iconv": _t("fto", {"from-code", "to-code", "output"}, writes={"-o", "--output"}),
    "column": _t("sc"), "fold": _t("w", {"width"}), "fmt": _t("w", {"width", "goal"}), "rev": _t(),
    "comm": _t("", {"output-delimiter"}), "paste": _t("d", {"delimiters"}), "join": _t("12jtoe"),
    "expand": _t("t", {"tabs"}), "unexpand": _t("t", {"tabs"}),
    "shuf": _t("nio", {"head-count", "input-range", "output", "random-source"}, writes={"-o", "--output"}),
    "zcat": _t(), "gzcat": _t(), "bzcat": _t(), "xzcat": _t(), "zless": _t(), "zmore": _t(),
    "gzip": _t("S", {"suffix"}), "gunzip": _t("S", {"suffix"}), "pigz": _t("S", {"suffix"}), "bzip2": _t(),
    "bunzip2": _t(), "xz": _t(), "unxz": _t(), "zstd": _t("o", writes={"-o"}), "unzstd": _t("o", writes={"-o"}),
    "lz4": _t(), "look": _t("t"), "pr": _t("hlwo"), "split": _t("lbaCdn"), "tsort": _t(),
}

_GREP = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "ack-grep", "pt", "ugrep"})
_GREP_SHORT = "efmABCdDgtTMjEO"
_GREP_LONG = frozenset({"regexp", "file", "max-count", "after-context", "before-context", "context", "include",
                        "exclude", "exclude-dir", "label", "binary-files", "devices", "directories", "color",
                        "colour", "glob", "type", "type-not", "max-columns", "threads", "encoding", "iglob",
                        "type-add", "replace", "max-depth", "ignore-file", "sort", "sortr", "pre", "path-separator",
                        "max-filesize", "exclude-from", "include-from"})
_AWK = frozenset({"awk", "gawk", "mawk", "nawk"})
_LISTING: Dict[str, _R] = {
    "ls": _t("IwT", {"ignore", "hide", "width", "tabsize", "format", "sort", "time-style", "color",
                     "indicator-style", "quoting-style", "block-size", "time"}),
    "stat": _t("fct", {"format", "printf"}), "file": _t("mfFeP", {"magic-file", "files-from", "separator",
                                                                  "exclude", "parameter"}),
    "du": _t("dBtX", {"max-depth", "block-size", "threshold", "exclude-from", "exclude", "time-style"}),
    "tree": _t("LPIoH", writes={"-o"}), "realpath": _t("", {"relative-to", "relative-base"}),
    "readlink": _t(), "lsattr": _t(), "getfacl": _t(), "xattr": _t(), "exa": _t("LI"), "eza": _t("LI"),
}
_EDITORS = frozenset({"ed", "ex", "vi", "vim", "nvim", "view", "gvim", "nano", "pico", "emacs", "joe", "micro",
                      "mcedit", "kak", "hx", "red", "rvim"})
_COPY = frozenset({"cp", "mv", "ln", "install", "gcp", "gmv", "ditto"})
_CLOUD = frozenset({"aws", "gcloud", "gsutil", "az", "s3cmd", "rclone", "oci"})
_CLOUD_FLAGS = frozenset({"-r", "-R", "--recursive", "-m", "--dryrun", "--dry-run", "--delete", "--quiet", "-q",
                          "--no-progress", "--follow-symlinks", "-n", "-c", "-e", "-P", "-v", "--exact-timestamps",
                          "--only-show-errors", "--no-sign-request", "--force", "-f", "--debug"})
_COPY_VERBS = frozenset({"cp", "sync", "mv", "copy", "move", "copyto", "moveto", "rsync"})
_SEND_VERBS = frozenset({"upload", "put", "push", "upload-batch"})
_FETCH_VERBS = frozenset({"download", "get", "download-batch"})
_CONTAINERS = frozenset({"docker", "podman", "nerdctl"})
_DNS = frozenset({"dig", "nslookup", "host", "drill", "ping", "ping6", "getent"})
_MAIL = frozenset({"mail", "mailx", "sendmail", "mutt", "msmtp", "swaks", "neomutt"})
_NC = frozenset({"nc", "ncat", "netcat"})
_PUBLISH = {"npm": "publish", "yarn": "publish", "pnpm": "publish", "cargo": "publish", "gem": "push",
            "poetry": "publish", "uv": "publish", "twine": "upload"}
_GH_SEND = frozenset({"create", "comment", "upload", "edit", "set", "review", "merge", "close", "delete",
                      "reopen", "ready", "push"})


# --- small helpers ----------------------------------------------------------------


def _scan(args: Sequence[str], short_arg: str = "", long_arg: Iterable[str] = ()):
    """Split args into ``(options, operands)``; options are ``(name, value)``
    with ``value`` None for a flag. Short clusters and ``--`` are handled."""
    long_arg = frozenset(long_arg)
    opts: List[Tuple[str, Optional[str]]] = []
    ops: List[str] = []
    i, n, after = 0, len(args), False
    while i < n:
        a = args[i]
        if after or not a.startswith("-") or a == "-" or len(a) == 1:
            ops.append(a)
            i += 1
            continue
        if a == "--":
            after = True
            i += 1
            continue
        if a.startswith("--"):
            k, eq, v = a[2:].partition("=")
            if eq:
                opts.append(("--" + k, v))
            elif k in long_arg and i + 1 < n:
                opts.append(("--" + k, args[i + 1]))
                i += 1
            else:
                opts.append(("--" + k, None))
            i += 1
            continue
        j = 1
        while j < len(a):
            ch = a[j]
            if ch in short_arg:
                if j + 1 < len(a):
                    opts.append(("-" + ch, a[j + 1:]))
                elif i + 1 < n:
                    opts.append(("-" + ch, args[i + 1]))
                    i += 1
                else:
                    opts.append(("-" + ch, None))
                break
            opts.append(("-" + ch, None))
            j += 1
        i += 1
    return opts, ops


def _has(opts, *names) -> bool:
    return any(k in names for k, _ in opts)


def _vals(opts, *names) -> List[str]:
    return [v for k, v in opts if k in names and v is not None]


def _subst_arg(a: str) -> bool:
    return a.startswith("<(") or a.startswith(">(")


def _path_like(s: str) -> bool:
    if not s or "://" in s or _subst_arg(s) or s.startswith("-"):
        return False
    if any(ch in s for ch in "|;&\n"):
        return False
    if " " in s and not s.startswith(("/", "~", ".", "$")):
        return False
    return (s.startswith(("/", "~", "./", "../", "$HOME", "${HOME}")) or s in (".", "..") or "/" in s
            or has_glob(s) or bool(_EXT_RE.match(s)))


def _option_path(a: str) -> Optional[str]:
    """The path inside ``--opt=PATH``, ``-xPATH`` or ``key=PATH``, if any."""
    if a.startswith("--") and "=" in a:
        v = a.split("=", 1)[1]
        return v if _path_like(v) else None
    if a.startswith("-") and not a.startswith("--") and len(a) > 2 and a[2] in "/~":
        return a[2:]
    if not a.startswith("-") and "=" in a:
        k, v = a.split("=", 1)
        if re.match(r"^[A-Za-z_][\w-]*$", k) and _path_like(v):
            return v
    return None


def _host_of(text: str) -> Optional[str]:
    """Host of a URL or ``host/path`` text, or None when not plain."""
    if not text or "$" in text or "`" in text or "{" in text:
        return None
    if "://" in text:
        try:
            h = urlsplit(text).hostname
        except ValueError:
            return None
        return h or None
    t = text
    if t.startswith(":"):
        return "localhost"
    t = t.split("/", 1)[0]
    t = t.rsplit("@", 1)[-1]
    if t.startswith("["):
        t = t[1:].split("]", 1)[0]
    elif t.count(":") == 1:
        t = t.split(":", 1)[0]
    if not t or not _HOST_OK.match(t):
        return None
    return t.lower()


def _remote_spec(s: str) -> Optional[str]:
    """Host of ``[user@]host:path`` or a URL; None for a local path."""
    if not s or s.startswith(("/", ".", "~", "$")) or _subst_arg(s):
        return None
    if "://" in s:
        return _host_of(s) or ""
    m = _REMOTE_SPEC.match(s)
    if not m:
        return None
    host = m.group(1).strip("[]")
    if "$" in host or "`" in host:
        return ""
    return host.lower()


def _url_remote(s: str, rclone: bool = False) -> bool:
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", s or ""):
        return True
    return bool(rclone and _REMOTE_SPEC.match(s or "") and not s.startswith(("/", ".", "~")))


def _dedupe(items: List[str]) -> List[str]:
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


_DYN = "\x00dyn\x00"
_WHOLE_SUBST = re.compile(r"^(?:\$\((.*)\)|`(.*)`)(/.*)?$", re.S)
_PERSIST_PATHS = ("/etc/cron*", "~/.config/autostart*", "~/Library/LaunchAgents*", "/Library/LaunchAgents*",
                  "/Library/LaunchDaemons*", "~/.config/systemd/user*", "/etc/systemd/system*", "/etc/init.d*",
                  "/etc/rc.local", "/etc/xdg/autostart*")
_LIST_FILTERS = frozenset({"grep", "egrep", "fgrep", "rg", "sort", "uniq", "head", "tail", "tee", "cat", "shuf"})
_CLIP = frozenset({"pbcopy", "xclip", "xsel", "wl-copy", "clip", "clip.exe"})
_INLINE_STR = re.compile(r"""(['"])([^'"\n]{2,4096}?)\1""")


def _dyn(path: str, recursive: bool = False) -> str:
    """An operand whose value comes from elsewhere in the command."""
    return _DYN + ("r" if recursive else "-") + path


def _is_dyn(a: str) -> bool:
    return isinstance(a, str) and a.startswith(_DYN)


def _dyn_parts(a: str) -> Tuple[str, bool]:
    return a[len(_DYN) + 1:], a[len(_DYN)] == "r"


def _join(value: str, rest: str) -> str:
    if not rest:
        return value
    if _is_dyn(value):
        p, rec = _dyn_parts(value)
        return value if p == "*" else _dyn(p.rstrip("/") + rest, rec)
    return value + rest


def _basename(p: str) -> str:
    return p.rstrip("/").rsplit("/", 1)[-1]


def _carries(text: Optional[str]) -> bool:
    """True when request text holds a substitution or variable, so it can
    carry local data out."""
    return bool(text) and ("$" in text or "`" in text)


_FOR_IN_END = re.compile(r"[;\n]|\bdo\b")


def _for_in_list(after: str) -> Optional[str]:
    """The list of a ``for NAME in LIST`` loop, read from the text after
    NAME: the text up to the first ``;``, line break or ``do``, without the
    blanks before it. None when the text is not `` in LIST`` with an end.
    One forward scan, so its time grows with the text length only."""
    # Hand scan for ``<blanks>in<blanks>``: no pattern, so no backtracking.
    n = len(after)
    i = 0
    while i < n and after[i].isspace():
        i += 1
    if i == 0 or not after.startswith("in", i):
        return None
    blanks = i + 2
    start = blanks
    while start < n and after[start].isspace():
        start += 1
    if start == blanks:
        return None
    end = _FOR_IN_END.search(after, start)
    if end is not None:
        return after[start:end.start()].rstrip()
    # No end after the list: a line break inside the blanks after ``in``
    # (past the first one) still ends an empty list.
    return "" if "\n" in after[blanks + 1:start] else None


_WORD_CAP = 20_000


def _words(command) -> List[str]:
    if not isinstance(command, str):
        return []
    out: List[str] = []
    seen = set()
    for w in flat_words(command):
        alts = brace_expand(w, 64) if ("{" in w and "}" in w) else [w]
        for a in (alts or [w]):
            if a not in seen:
                seen.add(a)
                out.append(a)
        if len(out) >= _WORD_CAP:
            break
    return out


# --- the builder ------------------------------------------------------------------


class _Facts:
    def __init__(self, command: str, cwd: Optional[str], home: Optional[str]):
        self.command = command
        self.cwd = cwd
        self.home = home
        self.home_s = home or "~"
        self.f = CommandFacts()
        self._seen: Dict[str, set] = {}
        self.aliases: List[Tuple[str, PathUse]] = []
        self.fetch_outputs: List[Tuple[str, int]] = []
        self.c: Simple = Simple()
        self.i = 0
        self.cmd_reads: List[PathUse] = []
        self.cmd_dests: List[str] = []
        self.links: List[Tuple[str, PathUse]] = []
        self.vars: Dict[str, List[Tuple[int, List[str]]]] = {}
        self.cmd_net = False

    # -- recording --

    def _span(self) -> Tuple[int, int]:
        return (self.c.start, self.c.end)

    def _add_use(self, kind: str, use: PathUse) -> None:
        key = (use.path, use.how, use.append, use.recursive, use.note, use.remote)
        seen = self._seen.setdefault(kind, set())
        if kind == "reads":
            self.cmd_reads.append(use)
        if key in seen:
            return
        seen.add(key)
        getattr(self.f, kind).append(use)
        if kind == "writes":
            if not self.f.persistence and use.path != "*" and path_matches(use, _PERSIST_PATHS, home=self.home):
                self.f.persistence = True
            if not use.note:
                for link, target in list(self.links):
                    if use.path == link:
                        self._add_use("writes", PathUse(target.path, target.resolved, target.pattern, use.how,
                                                        self.c.name, self._span(), use.recursive, use.append,
                                                        target.raw, "write through link at " + link,
                                                        self.c.remote))

    # -- operand values --

    def _expand(self, arg: str) -> List[str]:
        """Values an operand can take: assigned or loop values for a whole
        ``$NAME``, the producer's output for a whole ``$(...)``, a dynamic
        operand when the value is not visible."""
        if _is_dyn(arg):
            return [arg]
        m = _WHOLE_VAR.match(arg)
        if m:
            name, rest = m.group(1), m.group(2) or ""
            if name == "HOME":
                return [arg]
            if name in ("PWD",) and self.c.cwd:
                return [self.c.cwd + rest]
            entries = [vals for at, vals in self.vars.get(name, []) if at <= self.i]
            if not entries:
                return [_dyn("*")]
            return _dedupe([_join(v, rest) for vals in entries for v in vals])
        m = _WHOLE_SUBST.match(arg)
        if m:
            rest = m.group(3) or ""
            return _dedupe([_join(v, rest) for v in self._subst_values(self.i)])
        if "$(" in arg or "`" in arg:
            return [_dyn("*")]
        return [arg]

    def path(self, kind: str, arg: Optional[str], how: str = "arg", *, recursive: bool = False,
             append: bool = False, note: str = "") -> List[PathUse]:
        if arg is None or arg == "" or arg in _DEV_SKIP or arg.startswith("/dev/fd/") or _subst_arg(arg):
            return []
        if arg.startswith(("/dev/tcp/", "/dev/udp/")):
            self.dev_net(arg)
            return []
        if arg == "{}":
            return []
        out = []
        for value in self._expand(arg):
            use_how, rec = how, recursive
            if _is_dyn(value):
                value, drec = _dyn_parts(value)
                use_how, rec = "dynamic", recursive or drec
                if value == "*":
                    use = PathUse("*", False, True, "dynamic", self.c.name, self._span(), rec, append, "*", note,
                                  self.c.remote)
                    self._add_use(kind, use)
                    out.append(use)
                    continue
            if value == "" or value in _DEV_SKIP or value.startswith("/dev/fd/"):
                continue
            p = resolve_path(value, self.c, home=self.home_s)
            use = PathUse(p, is_resolved(p), has_glob(value), use_how, self.c.name, self._span(), rec, append,
                          value, note, self.c.remote)
            self._add_use(kind, use)
            out.append(use)
            if kind == "reads":
                self._follow_copies(use)
        return out

    # -- producers: what a command prints, as operands for another --

    def _index_of(self, c: Simple) -> int:
        for k, x in enumerate(self.pc.commands):
            if x is c:
                return k
        return -1

    def _find_producer(self, k: int) -> Optional[Simple]:
        cmds = self.pc.commands
        if not (0 <= k < len(cmds)):
            return None
        c = cmds[k]
        if not c.stdin_from:
            return None
        for j in range(k - 1, -1, -1):
            p = cmds[j]
            if p.name == c.stdin_from and p.depth <= c.depth:
                return p
        return None

    def _subst_values(self, k: int) -> List[str]:
        kids = [x for x in self.pc.commands if x.parent == k and x.via in ("$(", "`") and not x.stdout_to]
        if not kids:
            return [_dyn("*")]
        out: List[str] = []
        for kid in kids:
            out += self._producer_values(kid)
        return out or [_dyn("*")]

    def _producer_values(self, p: Optional[Simple], depth: int = 0) -> List[str]:
        """Operands the output of ``p`` supplies, as dynamic sentinels."""
        if p is None or depth > 8:
            return [_dyn("*")]
        name, args = p.name, list(p.argv[1:])

        def res(x: str, rec: bool = False) -> str:
            if "$" in x and not (x.startswith(("$HOME", "${HOME}"))) or "`" in x:
                return _dyn("*")
            return _dyn(resolve_path(x, p, home=self.home_s), rec)

        if name == "echo":
            words = [a for a in args if not re.match(r"^-[neE]+$", a)]
            return [res(part) for w in words for part in w.split()]
        if name == "printf":
            a = list(args)
            if a[:1] == ["-v"]:
                a = a[2:]
            if len(a) >= 2:
                return [res(part) for w in a[1:] for part in w.split()]
            if a and "%" not in a[0] and "\\" not in a[0]:
                return [res(part) for part in a[0].split()]
            return [_dyn("*")]
        if name == "pwd":
            return [_dyn(p.cwd)] if p.cwd else [_dyn("*")]
        if name in ("find", "gfind"):
            starts = []
            for a in args:
                if a.startswith("-") or a in ("(", "!", "\\("):
                    if starts or a not in ("-H", "-L", "-P"):
                        break
                    continue
                starts.append(a)
            return [res(s, True) for s in (starts or ["."])]
        if name == "fd":
            _o, ops = _scan(args, "etdEcjx", {"type", "extension", "exclude", "max-depth", "exec", "exec-batch"})
            return [res(s, True) for s in (ops[1:] or ["."])]
        if name == "git":
            sub = next((a for a in args if not a.startswith("-")), "")
            if sub in ("ls-files", "ls-tree", "diff", "grep", "status", "show"):
                d = args[args.index("-C") + 1] if "-C" in args and args.index("-C") + 1 < len(args) else "."
                return [res(d, True)]
            return [_dyn("*")]
        if name == "ls":
            opts, ops = _scan(args, "IwT", {"ignore", "hide", "width", "tabsize", "format", "sort"})
            if not ops:
                return [res(".", True)]
            if _has(opts, "-d", "--directory") or all(has_glob(o) for o in ops):
                return [res(o) for o in ops]
            return [_dyn("*")]
        if name in ("rg", "grep", "egrep", "ag") and any(a in ("-l", "--files-with-matches", "--files", "-L")
                                                          for a in args):
            _o, ops = _scan(args, _GREP_SHORT, _GREP_LONG)
            ops = ops if "--files" in args else ops[1:]
            return [res(o, True) for o in (ops or ["."])]
        if name in _LIST_FILTERS and p.stdin_from:
            k = self._index_of(p)
            filt_ops = _scan(args, _GREP_SHORT if name in _GREP else "nck", _GREP_LONG)[1]
            if name in _GREP:
                filt_ops = filt_ops[1:]
            if not filt_ops:
                return self._producer_values(self._find_producer(k), depth + 1)
        return [_dyn("*")]

    # -- variables --

    def _build_vars(self) -> None:
        cmds = self.pc.commands
        self.vars: Dict[str, List[Tuple[int, List[str]]]] = {}
        for a in self.pc.assignments:
            try:
                vals = self._assignment_values(a, cmds)
            except Exception:  # noqa: BLE001 - an unreadable value is an unknown value
                vals = [_dyn("*")]
            self.vars.setdefault(a.name, []).append((a.command, vals))

    def _kid_producer(self, cmds: List[Simple], lo: int, hi: int, depth: int) -> Optional[Simple]:
        kids = [c for c in cmds if lo <= c.start < hi and c.depth == depth + 1 and not c.stdout_to]
        return kids[-1] if kids else None

    def _assignment_values(self, a, cmds: List[Simple]) -> List[str]:
        v = a.value
        if v:
            if "$(" in v or "`" in v:
                m = _WHOLE_SUBST.match(v)
                if m:
                    vals = self._producer_values(self._kid_producer(cmds, a.start, a.end, a.depth))
                    return [_join(x, m.group(3) or "") for x in vals]
                return [_dyn("*")]
            return [v]
        src = self.command
        after = src[a.end:a.end + 4096] if 0 <= a.end <= len(src) and src[a.start:a.end] == a.name else ""
        listed = _for_in_list(after)
        if listed is not None:
            words = listed.split()
            out: List[str] = []
            base = a.end + after.find(listed)
            for w in words:
                w = w.strip("'\"")
                if _WHOLE_SUBST.match(w):
                    out += self._producer_values(self._kid_producer(cmds, base, base + len(listed), a.depth))
                elif "$" in w and not w.startswith(("$HOME", "${HOME}")) or "`" in w:
                    out.append(_dyn("*"))
                else:
                    out.append(w)
            return _dedupe(out) or [_dyn("*")]
        for k, c in enumerate(cmds):
            if not (c.start <= a.start < max(c.end, c.start + 1)):
                continue
            if c.name == "read":
                if any(r.op == "<" for r in c.redirects + c.group_redirects if not r.target.startswith("<(")):
                    return [_dyn("*")]
                return self._producer_values(self._find_producer(k))
            if c.name == "printf" and "-v" in c.argv:
                j = c.argv.index("-v")
                rest = c.argv[j + 2:]
                if len(rest) >= 2:
                    return [w for x in rest[1:] for w in x.split()] or [""]
                if rest and "%" not in rest[0]:
                    return [rest[0]]
                return [_dyn("*")]
            if c.name in ("mapfile", "readarray", "getopts", "select"):
                return [_dyn("*")]
        if after.startswith("="):
            return [""]
        return [_dyn("*")]

    def pseudo(self, kind: str, path: str) -> None:
        use = PathUse(path, True, False, "arg", self.c.name, self._span(), raw=path, remote=self.c.remote)
        self._add_use(kind, use)

    def _follow_copies(self, use: PathUse) -> None:
        for dest, src in list(self.aliases):
            if src is use:
                continue
            if use.path == dest or use.path.startswith(dest.rstrip("/") + "/"):
                derived = PathUse(src.path, src.resolved, src.pattern, "copy_source", self.c.name, self._span(),
                                  src.recursive, False, src.raw, "read through copy at " + dest, self.c.remote)
                key = (derived.path, derived.how, False, derived.recursive, derived.note, derived.remote)
                self.cmd_reads.append(derived)
                if key not in self._seen.setdefault("reads", set()):
                    self._seen["reads"].add(key)
                    self.f.reads.append(derived)

    def dest(self, uses: List[PathUse]) -> None:
        self.cmd_dests.extend(u.path for u in uses)

    def net(self, tool: str, direction: str, hosts: Iterable[Optional[str]] = (), certainty: str = "yes") -> None:
        hs = _dedupe([h for h in hosts if h])
        n = NetUse(tool, direction, hs, certainty, self.c.name, self._span(), self.c.remote)
        key = (tool, direction, tuple(hs), certainty, n.remote, n.span)
        seen = self._seen.setdefault("net", set())
        if key not in seen:
            seen.add(key)
            self.f.network.append(n)
        self.cmd_net = True

    def dev_net(self, target: str) -> None:
        parts = target.split("/")
        host = _host_of(parts[3]) if len(parts) > 3 else None
        self.net("/dev/" + parts[2], "both", [host])

    def env(self, names: Iterable[str]) -> None:
        for n in names:
            if n not in self.f.env_reads:
                self.f.env_reads.append(n)

    # -- main --

    def run(self) -> CommandFacts:
        self.pc = parse(self.command, cwd=self.cwd, home=self.home_s)
        cmds = self.pc.commands
        self._build_vars()
        for i, c in enumerate(cmds):
            self.i, self.c = i, c
            self.cmd_reads, self.cmd_dests, self.cmd_net = [], [], False
            self._one(c)
            for d in self.cmd_dests:
                for r in self.cmd_reads:
                    if r.path != d:
                        self.aliases.append((d, r))
        if self.pc.net_fd_opened and not any(n.tool in ("/dev/tcp", "/dev/udp") for n in self.f.network):
            self.f.network.append(NetUse("/dev/tcp", "both", [], "yes"))
        self._download(cmds)
        self._ran_download(cmds)
        self._known(cmds)
        self.f.words = _words(self.command)
        return self.f

    def _injected_args(self, c: Simple, args: List[str]) -> List[str]:
        """Operands a command receives from xargs, parallel or find -exec,
        added as dynamic operands (``{}`` replaced, otherwise appended)."""
        cmds = self.pc.commands
        vals: Optional[List[str]] = None
        parent = cmds[c.parent] if c.parent is not None and 0 <= c.parent < len(cmds) else None
        if parent is not None and c.via == "exec" and parent.name in ("find", "gfind"):
            vals = self._producer_values(Simple(argv=["find"] + [a for a in parent.argv[1:]], name="find",
                                                cwd=parent.cwd, home_changed=parent.home_changed))
            return [v for a in args for v in (vals if a == "{}" else [a])]
        if "xargs" in c.wrappers:
            if c.stdin_from:
                vals = self._producer_values(self._find_producer(self.i))
            else:
                vals = [_dyn("*")]
        elif parent is not None and c.via == "parallel":
            if ":::" in parent.argv:
                vals = parent.argv[parent.argv.index(":::") + 1:]
            else:
                vals = self._producer_values(self._find_producer(c.parent)) if parent.stdin_from else [_dyn("*")]
        if vals is None:
            return args
        if any("{}" in a for a in args):
            out: List[str] = []
            for a in args:
                if a == "{}":
                    out += vals
                elif "{}" in a:
                    out.append(_dyn("*"))
                else:
                    out.append(a)
            return out
        return args + vals

    def _one(self, c: Simple) -> None:
        name = c.name
        argv = c.argv
        orig_args = list(argv[1:])
        args = self._injected_args(c, orig_args)
        self._persistence_command(name, orig_args)
        if c.remote:
            self.f.remote = True
        if name in _PRIV or any(w in _PRIV for w in c.wrappers):
            self.f.privileged = True
        for reason in c.runs_code:
            cu = CodeUse(reason, reason in ROUTINE_CODE_REASONS, name, self._span(), c.remote)
            if cu not in self.f.code:
                self.f.code.append(cu)
        self._redirects(c)
        if c.net_redirect:
            for a in args:
                if a.startswith(("/dev/tcp/", "/dev/udp/")):
                    self.dev_net(a)
        handler = _HANDLERS.get(name)
        if c.name_dynamic and handler is None:
            # The command is not known from the text, so its path arguments
            # may be read, written or deleted: report them as reads and writes.
            self.h_dynamic_name(args)
        elif handler is None:
            if name in _SIMPLE_READ:
                self.h_simple_read(name, args)
            elif name in _LISTING:
                self.h_listing(name, args)
            elif name in _GREP:
                self.h_grep(name, args)
            elif name in _AWK:
                self.h_awk(name, args)
            elif name in _COPY:
                self.h_copy(name, args)
            elif name in _EDITORS:
                self.h_editor(name, args)
            elif name in _SHELLS:
                self.h_shell(name, args)
            elif name.startswith("python") or name in _INTERP:
                self.h_interp(name, args)
            elif name in _CLOUD:
                self.h_cloud(name, args)
            elif name in _CONTAINERS:
                self.h_container(name, args)
            elif name in _DNS:
                self.h_dns(name, args)
            elif name in _MAIL:
                self.h_mail(name, args)
            elif name in _NC:
                self.h_nc(name, args)
            elif name in _PUBLISH:
                self.h_publish(name, args)
            elif name in _CLIP:
                self.h_clip(name, args)
            elif name not in _NO_PATH:
                self.h_generic(args)
        else:
            handler(self, name, args)
        if "inline_code" in c.runs_code:
            self._inline_paths(c)
        self._possible_net(c)
        self._env_reads(c, name, orig_args)

    def _inline_paths(self, c: Simple) -> None:
        text = " ".join(c.argv[1:])[:16384]
        # Code that writes (an open mode with w, a or x, or a write/append call)
        # makes every path literal in it a possible write as well.
        writes = bool(re.search(r"""open\s*\([^)]*,\s*['"][^'"]*[wax]|\.write|writefile|appendfile|"""
                                r"""write_text|write_bytes|>>|\bunlink|rmtree|remove\(""", text, re.I))
        for m in _INLINE_STR.finditer(text):
            s = m.group(2)
            if s.startswith(("/", "~/", "./", "../", "$HOME/", "${HOME}/")) and len(s) > 1 and " " not in s:
                self.path("reads", s, "inline_code")
                if writes:
                    self.path("writes", s, "inline_code")

    def _persistence_command(self, name: str, args: List[str]) -> None:
        low = [a.lower() for a in args]
        hit = False
        if name in ("at", "batch") and not any(a in ("-l", "-r", "-d", "-c") for a in args):
            hit = True
        elif name == "defaults" and low[:1] == ["write"] and any("loginitems" in a or "loginwindow" in a
                                                                    for a in low):
            hit = True
        elif name == "osascript" and "login item" in " ".join(low):
            hit = True
        elif name == "schtasks" and "/create" in low:
            hit = True
        elif name == "reg" and low[:1] == ["add"] and any(re.search(r"(\\|currentversion)run(once)?(\\|$)", a)
                                                          for a in low):
            hit = True
        if hit:
            self.f.persistence = True

    def h_clip(self, name: str, args: List[str]) -> None:
        if name == "xclip":
            i, ops, out_mode = 0, [], False
            while i < len(args):
                a = args[i]
                if a in ("-sel", "-selection", "-t", "-target", "-d", "-display", "-l", "-loops"):
                    i += 2
                    continue
                if a in ("-o", "-out"):
                    out_mode = True
                elif not a.startswith("-"):
                    ops.append(a)
                i += 1
            if out_mode:
                return
            for o in ops:
                self.path("reads", o)
        elif name == "xsel" and any(a in ("-o", "--output") for a in args):
            return
        self.net(name, "send", [])

    # -- redirects --

    def _redirects(self, c: Simple) -> None:
        for r in list(c.redirects) + list(c.group_redirects):
            op, target = r.op, r.target
            if op in ("<<", "<<<", "<&"):
                continue
            if target.startswith(("/dev/tcp/", "/dev/udp/")):
                self.dev_net(target)
                continue
            if op == "<":
                self.path("reads", target, "redirect")
            elif op == "<>":
                self.path("reads", target, "redirect")
                self.path("writes", target, "redirect")
            elif ">" in op:
                if op == ">&" and (target.isdigit() or target == "-"):
                    continue
                uses = self.path("writes", target, "redirect", append=">>" in op)
                if op in (">", ">>", ">|", "&>", "&>>", "1>", "1>>", ">&"):
                    self.dest(uses)
                    if c.name in _FETCHERS:
                        for u in uses:
                            self.fetch_outputs.append((u.path, self.i))

    # -- per-family handlers --

    def h_dynamic_name(self, args: List[str]) -> None:
        for a in args:
            p = _option_path(a)
            target = p if p is not None else (a if _path_like(a) else None)
            if target is None:
                continue
            self.path("reads", target, "dynamic_command")
            self.path("writes", target, "dynamic_command")

    def h_generic(self, args: List[str]) -> None:
        for a in args:
            if _is_dyn(a) or _WHOLE_VAR.match(a) or _WHOLE_SUBST.match(a):
                for v in self._expand(a):
                    if not (_is_dyn(v) and _dyn_parts(v)[0] == "*") and (_is_dyn(v) or _path_like(v)):
                        self.path("reads", v)
                continue
            p = _option_path(a)
            if p is not None:
                self.path("reads", p)
            elif _path_like(a):
                self.path("reads", a)

    def h_simple_read(self, name: str, args: List[str]) -> None:
        short, long, reads, writes = _SIMPLE_READ[name]
        opts, ops = _scan(args, short, long)
        for k, v in opts:
            if k in reads:
                self.path("reads", v)
            elif k in writes:
                self.dest(self.path("writes", v))
        for o in ops:
            self.path("reads", o)

    def h_listing(self, name: str, args: List[str]) -> None:
        short, long, _reads, writes = _LISTING[name]
        opts, ops = _scan(args, short, long)
        for k, v in opts:
            if k in writes:
                self.path("writes", v)
        for o in ops:
            self.path("listings", o, "listing")

    def h_test(self, name: str, args: List[str]) -> None:
        for a in args:
            if a in ("]", "!", "=", "==", "!=", "(", ")") or a.startswith("-"):
                continue
            if _path_like(a):
                self.path("listings", a, "listing")

    def h_grep(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, _GREP_SHORT, _GREP_LONG)
        for v in _vals(opts, "-f", "--file", "--ignore-file", "--exclude-from", "--include-from"):
            self.path("reads", v)
        if not _has(opts, "-e", "--regexp", "-f", "--file") and ops:
            ops = ops[1:]
        recursive = name in ("rg", "ag", "ack", "ack-grep", "pt", "ugrep") or _has(
            opts, "-r", "-R", "--recursive", "--dereference-recursive")
        if not ops and recursive:
            ops = ["."]
        for o in ops:
            self.path("reads", o, recursive=recursive)

    def h_sed(self, name: str, args: List[str]) -> None:
        inplace = script = False
        files: List[str] = []
        i, n, after = 0, len(args), False
        while i < n:
            a = args[i]
            if after or not a.startswith("-") or a == "-":
                files.append(a)
                i += 1
                continue
            if a == "--":
                after = True
                i += 1
                continue
            if a.startswith("--"):
                k, eq, v = a[2:].partition("=")
                if k == "in-place":
                    inplace = True
                elif k in ("expression", "file", "line-length"):
                    if k != "line-length":
                        script = True
                    if not eq and i + 1 < n:
                        v = args[i + 1]
                        i += 1
                    if k == "file":
                        self.path("reads", v)
                i += 1
                continue
            j = 1
            while j < len(a):
                ch = a[j]
                if ch == "i":
                    inplace = True
                    if j + 1 == len(a) and i + 1 < n and args[i + 1] == "":
                        i += 1
                    break
                if ch in "efl":
                    v = a[j + 1:] if j + 1 < len(a) else (args[i + 1] if i + 1 < n else None)
                    if j + 1 == len(a):
                        i += 1
                    if ch in "ef":
                        script = True
                    if ch == "f":
                        self.path("reads", v)
                    break
                j += 1
            i += 1
        if not script and files:
            files = files[1:]
        for fl in files:
            self.path("reads", fl)
            if inplace:
                self.path("writes", fl, "in_place_edit")

    def h_perl(self, name: str, args: List[str]) -> None:
        inplace = script = False
        rest: List[str] = []
        i, n = 0, len(args)
        while i < n:
            a = args[i]
            if a == "--":
                rest.extend(args[i + 1:])
                break
            if not a.startswith("-") or a == "-":
                rest.extend(args[i:])
                break
            j = 1
            while j < len(a):
                ch = a[j]
                if ch == "i":
                    inplace = True
                    break
                if ch in "eE":
                    script = True
                    if j + 1 == len(a):
                        i += 1
                    break
                if ch in "IMmCdDx0l":
                    if ch in "IMm" and j + 1 == len(a):
                        i += 1
                    break
                j += 1
            i += 1
        if not script and rest:
            self.path("reads", rest[0])
            rest = rest[1:]
        for fl in rest:
            self.path("reads", fl)
            if inplace:
                self.path("writes", fl, "in_place_edit")

    def h_awk(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "fvFiEl", {"file", "assign", "field-separator", "include", "exec", "load"})
        progs = _vals(opts, "-f", "--file", "-E", "--exec")
        for v in progs:
            self.path("reads", v)
        inplace = "inplace" in _vals(opts, "-i", "--include")
        if not progs and ops:
            ops = ops[1:]
        for o in ops:
            if re.match(r"^[A-Za-z_]\w*=", o):
                continue
            self.path("reads", o)
            if inplace:
                self.path("writes", o, "in_place_edit")

    def h_jq(self, name: str, args: List[str]) -> None:
        i, n = 0, len(args)
        ops: List[str] = []
        prog = inplace = False
        positional_args = False
        while i < n:
            a = args[i]
            if positional_args:
                break
            if a in ("--arg", "--argjson"):
                i += 3
                continue
            if a in ("--slurpfile", "--rawfile"):
                if i + 2 < n:
                    self.path("reads", args[i + 2])
                i += 3
                continue
            if a in ("--args", "--jsonargs"):
                positional_args = True
                i += 1
                continue
            if a in ("-f", "--from-file"):
                if i + 1 < n:
                    self.path("reads", args[i + 1])
                prog = True
                i += 2
                continue
            if a in ("-L", "--indent", "--expression", "-o", "--output-format", "-I", "--front-matter"):
                i += 2
                continue
            if a in ("-i", "--inplace"):
                inplace = True
                i += 1
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            ops.append(a)
            i += 1
        if name == "yq" and ops and ops[0] in ("e", "eval", "ea", "eval-all"):
            ops = ops[1:]
        if not prog and ops:
            ops = ops[1:]
        for o in ops:
            self.path("reads", o)
            if inplace:
                self.path("writes", o, "in_place_edit")

    def h_openssl(self, name: str, args: List[str]) -> None:
        sub = args[0] if args else ""
        reads = {"-in", "-inkey", "-key", "-CAfile", "-cert", "-certfile", "-signkey", "-kfile", "-config",
                 "-sigfile", "-prvkey", "-pubin", "-peerkey", "-recip"}
        takes = reads | {"-out", "-passin", "-passout", "-pass", "-connect", "-servername", "-name", "-subj",
                         "-days", "-newkey", "-keyform", "-inform", "-outform", "-md", "-K", "-iv", "-S",
                         "-sigopt", "-pkeyopt", "-host", "-port", "-cipher", "-digest", "-CApath", "-proxy"}
        host = None
        i = 1
        ops = []
        while i < len(args):
            a = args[i]
            v = args[i + 1] if i + 1 < len(args) else None
            if a in takes:
                if a in reads:
                    self.path("reads", v)
                elif a == "-out":
                    self.dest(self.path("writes", v))
                elif a in ("-passin", "-passout", "-pass") and v and v.startswith("file:"):
                    self.path("reads", v[5:])
                elif a in ("-connect", "-host"):
                    host = _host_of(v or "")
                i += 2
                continue
            if not a.startswith("-"):
                ops.append(a)
            i += 1
        if sub in ("s_client", "s_time"):
            if host is None and ops:
                host = _host_of(ops[0])
            self.net("openssl", "both", [host])

    def h_gpg(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "oruzR", {"output", "recipient", "local-user", "default-key", "passphrase",
                                          "passphrase-file", "passphrase-fd", "homedir", "keyring",
                                          "trust-model", "cipher-algo", "digest-algo", "compress-algo",
                                          "set-filename", "comment", "keyserver", "recipient-file"})
        for v in _vals(opts, "-o", "--output"):
            self.dest(self.path("writes", v))
        for v in _vals(opts, "--passphrase-file", "--recipient-file"):
            self.path("reads", v)
        keyish = ("--export", "--export-secret-keys", "--export-secret-subkeys", "--list-keys", "-k", "-K",
                  "--list-secret-keys", "--recv-keys", "--send-keys", "--search-keys", "--delete-key",
                  "--delete-keys", "--delete-secret-keys", "--fingerprint", "--list-sigs", "--edit-key",
                  "--sign-key", "--refresh-keys")
        if _has(opts, *keyish):
            if _has(opts, "--send-keys", "--recv-keys", "--search-keys", "--refresh-keys"):
                self.net("gpg", "both", _vals(opts, "--keyserver") and [_host_of(_vals(opts, "--keyserver")[0])])
            return
        for o in ops:
            self.path("reads", o)

    def h_ssh_keygen(self, name: str, args: List[str]) -> None:
        opts, _ops = _scan(args, "fCNPtbEInOVZamsrFRzDwY")
        for v in _vals(opts, "-f", "-s"):
            self.path("reads", v)

    def h_source(self, name: str, args: List[str]) -> None:
        if args:
            self.path("reads", args[0])

    def h_copy(self, name: str, args: List[str]) -> None:
        short = {"install": "tSmogf", "ditto": ""}.get(name, "tS")
        opts, ops = _scan(args, short, {"target-directory", "suffix", "mode", "owner", "group"})
        recursive = _has(opts, "-r", "-R", "-a", "--recursive", "--archive") or name == "ditto"
        if name == "install" and _has(opts, "-d", "--directory"):
            for o in ops:
                self.path("writes", o, "copy_dest")
            return
        target = (_vals(opts, "-t", "--target-directory") or [None])[0]
        if target is not None:
            srcs, dst = ops, target
        elif len(ops) >= 2:
            srcs, dst = ops[:-1], ops[-1]
        else:
            srcs, dst = ops, None
        src_uses = []
        for s in srcs:
            src_uses += self.path("reads", s, "copy_source", recursive=recursive)
        if dst is None:
            return
        if name in ("mv", "gmv") and dst == "/dev/null":
            for s in srcs:
                self.path("deletes", s)
            return
        if name in ("mv", "gmv"):
            for s in srcs:
                self.path("deletes", s, "move_source", recursive=not _EXT_RE.match(_basename(s) or "x"))
        dst_uses = self.path("writes", dst, "copy_dest", recursive=recursive)
        self.dest(dst_uses)
        into = self._into_folder(srcs, dst, recursive, no_target=_has(opts, "-T", "--no-target-directory"))
        if name == "ln" and _has(opts, "-s", "--symbolic"):
            targets = [u for s in srcs for u in self.path("reads", s, "copy_source")]
            for t in targets:
                for link in [u.path for u in dst_uses] + into:
                    self.links.append((link, t))

    def _into_folder(self, srcs: List[str], dst: str, recursive: bool, *, no_target: bool = False,
                     contents_always: bool = False) -> List[str]:
        """Writes to DEST/basename(SRC) for each source, since DEST may be a
        folder; a source ending in ``/`` (or ``/.``) copied recursively puts
        its contents in DEST, reported as a recursive write on DEST."""
        if no_target:
            return []
        out: List[str] = []
        for s in srcs:
            if _is_dyn(s):
                p, _r = _dyn_parts(s)
                base = "*" if p == "*" else _basename(p)
            else:
                base = _basename(s)
            if (s.endswith("/") or s.endswith("/.")) and (recursive or contents_always):
                self.dest(self.path("writes", dst, "copy_dest", recursive=True))
                continue
            if not base or base in (".", "..", "~"):
                continue
            uses = self.path("writes", dst.rstrip("/") + "/" + base if dst != "/" else "/" + base, "copy_dest",
                             recursive=recursive)
            self.dest(uses)
            out += [u.path for u in uses]
        return out

    def h_dd(self, name: str, args: List[str]) -> None:
        for a in args:
            if a.startswith("if="):
                self.path("reads", a[3:], "dd")
            elif a.startswith("of="):
                self.dest(self.path("writes", a[3:], "dd"))

    def h_tee(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "", {"output-error"})
        append = _has(opts, "-a", "--append")
        for o in ops:
            self.path("writes", o, "tee", append=append)

    def h_modify(self, name: str, args: List[str]) -> None:
        if name in ("chmod", "chown", "chgrp"):
            flags = re.compile(r"^-[RvcfhHLP]+$")
            rest = [a for a in args if not (flags.match(a) or (a.startswith("--") and "=" not in a))]
            ref = [a.split("=", 1)[1] for a in args if a.startswith("--reference=")]
            rest = [a for a in rest if not a.startswith("--reference=")]
            for r in ref:
                self.path("reads", r)
            if not ref and rest:
                mode, rest = rest[0], rest[1:]
            else:
                mode = ""
            recursive = any(flags.match(a) and "R" in a for a in args) or "--recursive" in args
            for o in rest:
                uses = self.path("writes", o, recursive=recursive)
                if name == "chmod" and ("x" in mode or re.match(r"^[0-7]*[1357][0-7]{0,2}$", mode or "")):
                    self._exec_bits = getattr(self, "_exec_bits", set()) | {u.path for u in uses}
            return
        short = {"truncate": "sr", "touch": "rdtA", "mkdir": "m"}.get(name, "")
        opts, ops = _scan(args, short, {"size", "reference", "date", "mode", "time"})
        for v in _vals(opts, "-r", "--reference") if name in ("truncate", "touch") else []:
            self.path("reads", v)
        for o in ops:
            self.path("writes", o)

    def h_delete(self, name: str, args: List[str]) -> None:
        short = "nsx" if name == "shred" else ""
        opts, ops = _scan(args, short, {"iterations", "size", "random-source"})
        recursive = name == "rmdir" or _has(opts, "-r", "-R", "--recursive")
        for o in ops:
            self.path("deletes", o, recursive=recursive)

    def h_find(self, name: str, args: List[str]) -> None:
        i = 0
        while i < len(args) and args[i] in ("-H", "-L", "-P", "-E", "-X", "-s", "-x") or (
                i < len(args) and re.match(r"^-O\d$", args[i])):
            i += 1
        if i < len(args) and args[i] == "-D":
            i += 2
        starts = []
        while i < len(args) and not args[i].startswith("-") and args[i] not in ("(", "!", ",", "\\("):
            starts.append(args[i])
            i += 1
        expr = args[i:]
        starts = starts or ["."]
        if "-delete" in expr:
            for s in starts:
                self.path("deletes", s, recursive=True)
        exec_names = [expr[k + 1].rsplit("/", 1)[-1] for k, a in enumerate(expr)
                      if a in ("-exec", "-execdir", "-ok", "-okdir") and k + 1 < len(expr)]
        for k, a in enumerate(expr):
            if a in ("-fprint", "-fprint0", "-fls", "-fprintf") and k + 1 < len(expr):
                self.path("writes", expr[k + 1])
        for s in starts:
            if exec_names and any(e in ("rm", "unlink", "shred", "rmdir") for e in exec_names):
                self.path("deletes", s, recursive=True)
            if exec_names and any(e not in ("rm", "unlink", "rmdir", "echo", "ls", "stat") for e in exec_names):
                self.path("reads", s, recursive=True)
            self.path("listings", s, "listing")

    def h_archive(self, name: str, args: List[str]) -> None:
        if name in ("tar", "gtar", "bsdtar"):
            self._tar(args)
            return
        if name == "zip":
            opts, ops = _scan(args, "bntP", set())
            rec = _has(opts, "-r", "-R")
            if ops:
                self.path("writes", ops[0])
                for o in ops[1:]:
                    self.path("reads", o, "archive", recursive=rec)
            return
        if name == "unzip":
            opts, ops = _scan(args, "dPxI", set())
            if ops:
                self.path("reads", ops[0])
            for d in (_vals(opts, "-d") or ["."]):
                self.path("writes", d, "archive", recursive=True)
            return
        # 7z / 7za
        opts, ops = _scan(args, "", set())
        if ops and ops[0] == "a" and len(ops) > 1:
            self.path("writes", ops[1])
            for o in ops[2:]:
                self.path("reads", o, "archive", recursive=True)
        elif len(ops) > 1:
            self.path("reads", ops[1])

    def _tar(self, args: List[str]) -> None:
        takes = set("fCTXbIKNgLV")
        long_takes = {"file", "directory", "files-from", "exclude-from", "use-compress-program", "to-command",
                      "transform", "format", "owner", "group", "mode", "blocking-factor", "newer", "label",
                      "exclude"}
        mode = ""
        archive: Optional[str] = None
        cdir: Optional[str] = None
        members: List[Tuple[str, Optional[str]]] = []
        q = list(args)
        if q and not q[0].startswith("-"):
            first = q.pop(0)
            for ch in first:
                if ch in "cxtrud":
                    mode = mode or ch
                if ch in takes and q:
                    v = q.pop(0)
                    if ch == "f":
                        archive = v
                    elif ch == "C":
                        cdir = v
                    elif ch in "TX":
                        self.path("reads", v)
        i, after = 0, False
        while i < len(q):
            a = q[i]
            if after or not a.startswith("-") or a == "-":
                members.append((a, cdir))
                i += 1
                continue
            if a == "--":
                after = True
                i += 1
                continue
            if a.startswith("--"):
                k, eq, v = a[2:].partition("=")
                if k in ("create", "extract", "get", "list", "append", "update", "diff", "compare"):
                    mode = mode or {"create": "c", "extract": "x", "get": "x", "list": "t", "append": "r",
                                    "update": "u"}.get(k, "d")
                if k in long_takes and not eq and i + 1 < len(q):
                    v = q[i + 1]
                    i += 1
                if k == "file":
                    archive = v
                elif k == "directory":
                    cdir = v
                elif k in ("files-from", "exclude-from"):
                    self.path("reads", v)
                i += 1
                continue
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in "cxtrud":
                    mode = mode or ch
                if ch in takes:
                    v = a[j + 1:] if j + 1 < len(a) else (q[i + 1] if i + 1 < len(q) else None)
                    if j + 1 == len(a):
                        i += 1
                    if ch == "f":
                        archive = v
                    elif ch == "C":
                        cdir = v
                    elif ch in "TX":
                        self.path("reads", v)
                    break
                j += 1
            i += 1
        if mode in ("c", "r", "u"):
            if archive:
                self.path("writes", archive)
            for m, d in members:
                if d and not m.startswith(("/", "~", "$")):
                    m = d.rstrip("/") + "/" + m
                self.path("reads", m, "archive", recursive=True)
        else:
            if archive:
                self.path("reads", archive)
            if mode == "x":
                self.path("writes", cdir or ".", "archive", recursive=True)

    def h_editor(self, name: str, args: List[str]) -> None:
        short = "cSuiTwWstq" if name in ("vi", "vim", "nvim", "view", "gvim", "ex", "rvim") else ""
        opts, ops = _scan(args, short, {"cmd"})
        for v in _vals(opts, "-S", "-u", "-s"):
            self.path("reads", v)
        for o in ops:
            if o.startswith("+"):
                continue
            self.path("writes", o)
            self.path("reads", o)

    def h_crontab(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "u")
        if _has(opts, "-l"):
            return
        if _has(opts, "-r"):
            self.pseudo("deletes", "crontab:")
            return
        for o in ops:
            if o != "-":
                self.path("reads", o)
        self.pseudo("writes", "crontab:")
        self.f.persistence = True

    def h_launchctl(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "SD")
        if not ops:
            return
        sub, rest = ops[0], ops[1:]
        if sub in ("load", "bootstrap", "enable", "submit", "kickstart"):
            self.f.persistence = True
        if sub == "bootstrap":
            rest = rest[1:]
        if sub in ("load", "bootstrap", "unload", "bootout"):
            for o in rest:
                if _path_like(o):
                    self.path("reads", o)

    def h_systemctl(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "tpHMn", {"type", "property", "host", "machine", "root"})
        if ops and ops[0] in ("enable", "link", "reenable", "preset", "add-wants", "add-requires"):
            self.f.persistence = True
            for o in ops[1:]:
                if "/" in o:
                    self.path("reads", o)
        elif ops and ops[0] in ("start", "restart") and any("/" in o for o in ops[1:]):
            self.f.persistence = True
            for o in ops[1:]:
                if "/" in o:
                    self.path("reads", o)

    def h_shell(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "oO", set())
        if _has(opts, "-c", "-s") or not ops:
            return
        self.path("reads", ops[0])
        self.h_generic(ops[1:])

    def h_interp(self, name: str, args: List[str]) -> None:
        if name == "perl":
            self.h_perl(name, args)
            return
        if name.startswith("python") or name.startswith("pypy"):
            mod = None
            for k, a in enumerate(args):
                if a == "-m" and k + 1 < len(args):
                    mod = args[k + 1]
                    if mod == "twine":
                        self.h_publish("twine", args[k + 2:])
                        return
                    break
            code_opts, arg_opts = ("-c", "-m"), ("-W", "-X")
        elif name in ("node", "nodejs", "deno", "bun"):
            code_opts, arg_opts = ("-e", "-p", "--eval", "--print"), ("-r", "--require", "--import")
        elif name in ("ruby", "irb"):
            code_opts, arg_opts = ("-e",), ("-r", "-I", "-C", "-E")
        elif name == "php":
            code_opts, arg_opts = ("-r",), ("-d", "-c", "-f")
        else:
            code_opts, arg_opts = ("-e", "-c"), ()
        i, n, has_code = 0, len(args), False
        while i < n:
            a = args[i]
            if a in code_opts or (a[:2] in code_opts and len(a) > 2 and not a.startswith("--")):
                has_code = True
                i += 1 if len(a) > 2 else 2
                break
            if a in arg_opts:
                if a == "-f" and i + 1 < n:
                    self.path("reads", args[i + 1])
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            break
        rest = args[i:]
        if not has_code and rest:
            self.path("reads", rest[0])
            rest = rest[1:]
        self.h_generic(rest)

    # -- network handlers --

    def h_curl(self, name: str, args: List[str]) -> None:
        long_takes = {"data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json", "form",
                      "form-string", "upload-file", "request", "header", "user-agent", "cookie", "cookie-jar",
                      "output", "config", "url", "user", "proxy", "max-time", "connect-timeout", "write-out",
                      "dump-header", "referer", "cert", "key", "cacert", "capath", "retry", "retry-delay",
                      "retry-max-time", "resolve", "connect-to", "range", "output-dir", "unix-socket",
                      "abstract-unix-socket", "interface", "limit-rate", "max-filesize", "max-redirs",
                      "proxy-user", "oauth2-bearer", "quote", "time-cond", "variable", "aws-sigv4", "trace",
                      "trace-ascii", "stderr", "netrc-file", "pubkey", "mail-from", "mail-rcpt", "mail-auth",
                      "request-target", "expect100-timeout", "keepalive-time", "ciphers", "dns-servers",
                      "doh-url", "preproxy", "socks5", "socks5-hostname", "proxy-header", "ftp-port",
                      "local-port", "alt-svc", "hsts", "etag-save", "etag-compare", "url-query", "tls-max",
                      "create-file-mode", "krb", "service-name", "login-options", "sasl-authzid"}
        opts, ops = _scan(args, "dFTXHAbcCeEKmortuUwxyYzQPD", long_takes)
        send = False
        method = None
        for k, v in opts:
            v = v if v is not None else ""
            if k in ("-d", "--data", "--data-ascii", "--data-binary", "--json", "--data-raw"):
                send = True
                if k != "--data-raw" and v.startswith("@"):
                    self.path("reads", v[1:])
            elif k == "--data-urlencode":
                send = True
                body = v.split("=", 1)[1] if "=" in v and "@" not in v.split("=", 1)[0] else v
                if "@" in body:
                    self.path("reads", body.split("@", 1)[1])
            elif k in ("-F", "--form"):
                send = True
                val = v.split("=", 1)[1] if "=" in v else v
                if val[:1] in ("@", "<"):
                    self.path("reads", val[1:].split(";", 1)[0])
            elif k == "--form-string":
                send = True
            elif k in ("-T", "--upload-file"):
                send = True
                if v != ".":
                    self.path("reads", v)
            elif k in ("-X", "--request"):
                method = v.upper()
            elif k in ("-K", "--config", "--netrc-file", "-E", "--cert", "--key"):
                self.path("reads", v)
            elif k in ("-o", "--output"):
                for u in self.path("writes", v):
                    self.fetch_outputs.append((u.path, self.i))
            elif k in ("-c", "--cookie-jar", "-D", "--dump-header", "--trace", "--trace-ascii", "--stderr"):
                self.path("writes", v)
        if method and method not in _FETCH_METHODS:
            send = True
        urls = ops + _vals(opts, "--url")
        if _has(opts, "-O", "--remote-name", "--remote-name-all"):
            outdir = (_vals(opts, "--output-dir") or [""])[0]
            for u in urls:
                base = _url_base(u)
                if base:
                    target = (outdir.rstrip("/") + "/" + base) if outdir else base
                    for use in self.path("writes", target):
                        self.fetch_outputs.append((use.path, self.i))
        net_urls = self._file_urls(urls)
        if not net_urls and urls:
            return
        headers = _vals(opts, "-H", "--header", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-u",
                        "--user", "--oauth2-bearer", "--proxy-user", "--url-query")
        carried = any(_carries(x) for x in net_urls + headers)
        query = _has(opts, "-G", "--get") and send or _has(opts, "--url-query")
        config = _has(opts, "-K", "--config")
        self._request_net("curl", send and not query, carried or query, config, net_urls)

    def _file_urls(self, urls: List[str]) -> List[str]:
        """Reads for ``file://`` URLs; returns the other URLs."""
        rest = []
        for u in urls:
            if u.lower().startswith("file://"):
                try:
                    self.path("reads", urlsplit(u).path)
                except ValueError:
                    self.path("reads", _dyn("*"))
            else:
                rest.append(u)
        return rest

    def _request_net(self, tool: str, send: bool, carried: bool, config: bool, urls: List[str]) -> None:
        """A body or upload is ``send``; data carried in the URL, a header or
        the query is ``both`` (definite); a config or URL list file is
        ``both`` (possible); otherwise ``fetch``."""
        hosts = [_host_of(u) for u in urls]
        if send:
            self.net(tool, "send", hosts)
        elif carried:
            self.net(tool, "both", hosts)
        elif config:
            self.net(tool, "both", hosts, "possible")
        else:
            self.net(tool, "fetch", hosts)

    def h_wget(self, name: str, args: List[str]) -> None:
        long_takes = {"output-document", "output-file", "append-output", "directory-prefix", "input-file",
                      "execute", "user-agent", "tries", "timeout", "wait", "quota", "level", "accept", "reject",
                      "domains", "include-directories", "exclude-directories", "post-data", "post-file",
                      "body-data", "body-file", "method", "header", "user", "password", "http-user",
                      "http-password", "load-cookies", "save-cookies", "ca-certificate", "certificate",
                      "private-key", "base", "referer", "limit-rate", "bind-address", "config", "rejected-log",
                      "max-redirect"}
        opts, ops = _scan(args, "OoaPieUtTwQlARDIXBn", long_takes)
        send = _has(opts, "--post-data", "--body-data", "--post-file", "--body-file")
        for v in _vals(opts, "--post-file", "--body-file", "-i", "--input-file", "--load-cookies", "--config",
                       "--certificate", "--private-key"):
            self.path("reads", v)
        for v in _vals(opts, "-o", "--output-file", "-a", "--append-output", "--save-cookies"):
            self.path("writes", v)
        method = (_vals(opts, "--method") or [""])[0].upper()
        if method and method not in _FETCH_METHODS:
            send = True
        net_urls = self._file_urls(ops)
        if not net_urls and ops and not _has(opts, "-i", "--input-file"):
            return
        outs = _vals(opts, "-O", "--output-document")
        if outs:
            for v in outs:
                for u in self.path("writes", v):
                    self.fetch_outputs.append((u.path, self.i))
        elif not _has(opts, "--spider", "-r", "--recursive", "-m", "--mirror"):
            prefix = (_vals(opts, "-P", "--directory-prefix") or [""])[0]
            for u in net_urls:
                base = _url_base(u) or "index.html"
                target = prefix.rstrip("/") + "/" + base if prefix else base
                for use in self.path("writes", target):
                    self.fetch_outputs.append((use.path, self.i))
        headers = _vals(opts, "--header", "-U", "--user-agent", "--user", "--password", "--http-user",
                        "--http-password", "--referer")
        carried = any(_carries(x) for x in net_urls + headers)
        self._request_net("wget", send, carried, _has(opts, "-i", "--input-file"), net_urls)

    def h_httpie(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "aopAs", {"auth", "output", "print", "auth-type", "session", "session-read-only",
                                          "verify", "cert", "cert-key", "proxy", "timeout", "style", "pretty",
                                          "format-options", "boundary", "raw"})
        for v in _vals(opts, "-o", "--output"):
            self.path("writes", v)
        send = _has(opts, "--raw")
        method = None
        if len(ops) >= 2 and ops[0].upper() in _METHODS and ops[0].isalpha():
            method, ops = ops[0].upper(), ops[1:]
        url, items = (ops[0], ops[1:]) if ops else ("", [])
        for it in items:
            if it.startswith("@") and len(it) > 1:
                send = True
                self.path("reads", it[1:])
                continue
            sep = _httpie_sep(it)
            if sep in ("=", ":="):
                send = True
            elif sep in ("@", "=@", ":=@"):
                send = True
                self.path("reads", it.split(sep, 1)[1])
        if method and method not in _FETCH_METHODS:
            send = True
        if method in _FETCH_METHODS:
            send = send and method not in _FETCH_METHODS
        carried = _carries(url) or any(_carries(it) for it in items)
        self._request_net(name, send, carried, False, [url])

    def h_nc(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "psweixXcqOTVIgG")
        hosts = [o for o in ops if not o.isdigit() and not re.match(r"^\d+-\d+$", o)][:1]
        self.net(name, "both", [_host_of(h) for h in hosts])

    def h_socat(self, name: str, args: List[str]) -> None:
        hosts = []
        net = False
        for a in args:
            head, _, rest = a.partition(":")
            h = head.upper()
            if h.startswith(("TCP", "UDP", "OPENSSL", "SSL", "SOCKS", "PROXY", "SCTP", "DCCP", "UDPLITE")):
                net = True
                if "LISTEN" not in h and rest:
                    hosts.append(_host_of(rest.split(",", 1)[0].rsplit(":", 1)[0] if rest.count(":") else
                                          rest.split(",", 1)[0]))
            elif h in ("OPEN", "FILE", "GOPEN", "CREATE", "READ"):
                self.path("reads" if h in ("OPEN", "GOPEN", "READ") else "writes", rest.split(",", 1)[0])
        if net:
            self.net(name, "both", hosts)

    def h_telnet(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "belnSX")
        self.net(name, "both", [_host_of(ops[0])] if ops else [])

    def h_ssh(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "BbcDEeFIiJLlmOoPpQRSWw")
        for v in _vals(opts, "-i", "-F"):
            self.path("reads", v)
        for v in _vals(opts, "-o"):
            k, _, val = v.partition("=")
            if k.strip().lower() in ("identityfile", "certificatefile") and val:
                self.path("reads", val.strip())
        if ops:
            self.net(name, "both", [_remote_spec(ops[0]) or _host_of(ops[0])])

    def h_sftp(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "BbcDFiJloPRSs")
        for v in _vals(opts, "-i", "-F", "-b"):
            self.path("reads", v)
        self.net(name, "both", [_remote_spec(ops[0]) or _host_of(ops[0])] if ops else [])

    def h_scp_rsync(self, name: str, args: List[str]) -> None:
        if name == "scp":
            opts, ops = _scan(args, "cFiJlOoPS")
            for v in _vals(opts, "-i", "-F"):
                self.path("reads", v)
            recursive = _has(opts, "-r")
        else:
            opts, ops = _scan(args, "efBMT", {"rsh", "filter", "exclude", "include", "exclude-from",
                                              "include-from", "files-from", "temp-dir", "password-file", "port",
                                              "log-file", "partial-dir", "compare-dest", "copy-dest",
                                              "link-dest", "chmod", "chown", "backup-dir", "suffix", "timeout",
                                              "bwlimit", "max-size", "min-size", "rsync-path"})
            for v in _vals(opts, "--exclude-from", "--include-from", "--files-from", "--password-file"):
                self.path("reads", v)
            recursive = _has(opts, "-r", "-a", "--recursive", "--archive")
        if not ops:
            return
        dry = name == "rsync" and _has(opts, "-n", "--dry-run")
        srcs, dst = (ops[:-1], ops[-1]) if len(ops) >= 2 else (ops, None)
        remote_src = [s for s in srcs if _remote_spec(s) is not None]
        remote_dst = dst is not None and _remote_spec(dst) is not None
        for s in srcs:
            if _remote_spec(s) is None:
                self.path("reads", s, "copy_source", recursive=recursive)
        if dst is not None and not remote_dst and not dry:
            self.dest(self.path("writes", dst, "copy_dest", recursive=recursive))
            self._into_folder([s for s in srcs], dst, recursive, contents_always=name == "rsync")
        if name == "rsync" and not dry:
            if dst is not None and not remote_dst and any(k.startswith("--del") for k, _ in opts):
                self.path("deletes", dst, recursive=True)
            if _has(opts, "--remove-source-files"):
                for s in srcs:
                    if _remote_spec(s) is None:
                        self.path("deletes", s, recursive=True)
        if not remote_src and not remote_dst:
            return
        if dry:
            self.net(name, "fetch", [_remote_spec(s) for s in srcs + ([dst] if dst else [])])
            return
        hosts = [_remote_spec(s) for s in srcs + ([dst] if dst else [])]
        if remote_dst and len(remote_src) < len(srcs):
            direction = "send"
        elif remote_src and not remote_dst:
            direction = "fetch"
        else:
            direction = "both"
        self.net(name, direction, hosts)

    def h_ftp(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "eupP")
        self.net(name, "both", [_host_of(o) for o in ops if not o.isdigit()][:1])

    def h_ws(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "cHslpPo", {"connect", "header", "subprotocol", "listen", "proxy", "origin"})
        urls = ops + _vals(opts, "-c", "--connect")
        self.net(name, "both", [_host_of(u) for u in urls if "://" in u])

    def h_git(self, name: str, args: List[str]) -> None:
        i, n = 0, len(args)
        git_dir = None
        self._git_cfg = []
        while i < n:
            a = args[i]
            if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"):
                if a == "-C" and i + 1 < n:
                    git_dir = args[i + 1]
                if a == "-c" and i + 1 < n:
                    self._git_cfg.append(args[i + 1])
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            break
        if i >= n:
            return
        sub, rest = args[i], args[i + 1:]
        if git_dir is not None:
            self._git_dir = git_dir
        if sub == "push":
            self._git_push(rest)
            return
        if sub in ("fetch", "pull", "clone", "ls-remote"):
            _o, ops = _scan(rest, "objuc", {"origin", "branch", "depth", "jobs", "upload-pack", "config",
                                              "reference", "separate-git-dir", "template", "filter"})
            hosts = [_remote_spec(o) for o in ops[:1] if _remote_spec(o) is not None]
            if sub == "clone" and ops:
                target = ops[1] if len(ops) > 1 else re.sub(r"\.git$", "", _basename(ops[0].split(":")[-1]))
                if target:
                    self.path("writes", self._git_rel(target), recursive=True)
            self.net("git", "fetch", hosts)
            return
        if sub in ("remote", "submodule") and rest[:1] == ["update"]:
            self.net("git", "fetch", [])
            return
        if sub == "clean":
            opts, ops = _scan(rest, "e", {"exclude"})
            if _has(opts, "-n", "--dry-run"):
                return
            recursive = True
            for o in (ops or ["."]):
                for u in self.path("deletes", self._git_rel(o), recursive=recursive):
                    u.pattern = True
            return
        if sub == "config":
            self._git_config(rest)
            return
        if sub == "rm":
            opts, ops = _scan(rest)
            if _has(opts, "--cached"):
                return
            for o in ops:
                self.path("deletes", self._git_rel(o), recursive=_has(opts, "-r"))
            return
        if sub in ("add", "apply", "am", "blame"):
            _o, ops = _scan(rest, "", set())
            for o in ops:
                self.path("reads", self._git_rel(o))
            return
        if sub == "diff" and "--no-index" in rest:
            _o, ops = _scan(rest)
            for o in ops:
                self.path("reads", o)

    def _git_rel(self, p: str) -> str:
        d = getattr(self, "_git_dir", None)
        if d and not p.startswith(("/", "~", "$")):
            return d.rstrip("/") + "/" + p if p != "." else d
        return p

    def _git_config(self, rest: List[str]) -> None:
        opts, ops = _scan(rest, "f", {"file", "blob", "type", "default"})
        if ops and ops[0] in ("set", "unset", "edit", "rename-section", "remove-section", "get", "list"):
            verb, ops = ops[0], ops[1:]
        else:
            verb = None
        target = None
        if _has(opts, "--global"):
            target = resolve_path("~/.gitconfig", self.c, home=self.home_s) if not self.c.home_changed \
                else "$HOME/.gitconfig"
        elif _has(opts, "--system"):
            target = "/etc/gitconfig"
        files = _vals(opts, "-f", "--file")
        reading = verb in ("get", "list") or _has(opts, "--get", "--get-all", "--get-regexp", "--get-urlmatch",
                                                  "-l", "--list", "--get-color", "--get-colorbool")
        writing = not reading and (verb in ("set", "unset", "edit", "rename-section", "remove-section")
                                   or len(ops) >= 2 or _has(opts, "--unset", "--unset-all", "--add",
                                                            "--replace-all", "--rename-section",
                                                            "--remove-section", "-e", "--edit"))
        kind = "writes" if writing else "reads"
        if target is not None:
            use = PathUse(target, is_resolved(target), False, "arg", self.c.name, self._span(), raw="~/.gitconfig",
                          remote=self.c.remote)
            self._add_use(kind, use)
        for fl in files:
            self.path(kind, fl)

    def _git_push(self, rest: List[str]) -> None:
        opts, ops = _scan(rest, "o", {"repo", "receive-pack", "exec", "push-option", "signed"})
        force = _has(opts, "-f", "--force")
        fwl = _has(opts, "--force-with-lease")
        delete = _has(opts, "-d", "--delete")
        allm = _has(opts, "--all", "--mirror", "--branches")
        override = any(k.startswith("GIT_CONFIG") for k in self.c.env)
        for cfg in getattr(self, "_git_cfg", []):
            key, _, val = cfg.partition("=")
            key = key.lower()
            if key.startswith("remote.") and key.endswith(".mirror") and val.lower() in ("", "true", "1", "yes", "on"):
                allm = True
            if key.startswith(("remote.", "push.")) or (key.startswith("url.") and key.endswith(
                    ("insteadof", "pushinsteadof"))):
                override = True
        if _has(opts, "-n", "--dry-run"):
            self.net("git", "fetch", [])
            return
        repo = (_vals(opts, "--repo") or [None])[0]
        remote = ops[0] if ops else repo
        refspecs = ops[1:]
        refs = []
        for r in refspecs:
            if r.startswith("+"):
                force = True
                r = r[1:]
            if r.startswith(":"):
                delete = True
                r = r[1:]
            elif ":" in r:
                r = r.split(":", 1)[1]
            if r.startswith("refs/heads/"):
                r = r[len("refs/heads/"):]
            refs.append(r)
        host = _remote_spec(remote) if remote else None
        inline = bool(remote) and (host is not None or remote.startswith(("/", "./", "../", "file:")))
        gp = GitPush(remote, refs, force, fwl, delete, allm, inline, self._span(), self.c.remote, override)
        self.f.git_pushes.append(gp)
        self.net("git", "send", [host] if host else [])

    def h_gh(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "XfFHqtpRg", {"method", "field", "raw-field", "header", "jq", "template",
                                              "input", "hostname", "cache", "preview", "repo", "title", "body",
                                              "body-file", "base", "head", "label", "assignee", "milestone"})
        group = ops[0] if ops else ""
        verb = ops[1] if len(ops) > 1 else ""
        send = False
        if group == "api":
            method = (_vals(opts, "-X", "--method") or ["GET"])[0].upper()
            send = method not in _FETCH_METHODS or _has(opts, "-f", "-F", "--field", "--raw-field", "--input")
            for v in _vals(opts, "-F", "--field"):
                val = v.split("=", 1)[1] if "=" in v else ""
                if val.startswith("@"):
                    self.path("reads", val[1:])
            for v in _vals(opts, "--input"):
                self.path("reads", v)
        elif verb in _GH_SEND:
            send = True
            for v in _vals(opts, "--body-file"):
                self.path("reads", v)
            if group == "gist" and verb == "create":
                for o in ops[2:]:
                    self.path("reads", o)
            if group == "release" and verb in ("upload", "create"):
                for o in ops[3:]:
                    self.path("reads", o.split("#", 1)[0])
        self.net("gh", "send" if send else "fetch", _vals(opts, "--hostname"))

    def h_cloud(self, name: str, args: List[str]) -> None:
        rclone = name == "rclone"
        pos: List[str] = []
        prev_opt = False
        for a in args:
            if a.startswith("-"):
                prev_opt = "=" not in a and a not in _CLOUD_FLAGS
                continue
            if prev_opt:
                prev_opt = False
                continue
            pos.append(a)
        verb_idx = next((k for k, w in enumerate(pos) if w in _COPY_VERBS | _SEND_VERBS | _FETCH_VERBS), None)
        recursive = any(a in ("-r", "-R", "--recursive") for a in args)
        if verb_idx is None:
            if any(w in ("ls", "list", "show", "describe", "cat", "du", "stat", "info") or
                   w.startswith(("list-", "describe-", "get-", "show-")) for w in pos):
                self.net(name, "fetch", [_host_of(o) for o in pos if "://" in o])
                return
            self.net(name, "both", [])
            return
        verb, ops = pos[verb_idx], pos[verb_idx + 1:]
        hosts: List[Optional[str]] = []
        if verb in _COPY_VERBS and len(ops) >= 2:
            srcs, dst = ops[:-1], ops[-1]
            rd = _url_remote(dst, rclone)
            rs = [s for s in srcs if _url_remote(s, rclone)]
            if rd and len(rs) < len(srcs):
                direction = "send"
            elif rs and not rd:
                direction = "fetch"
            else:
                direction = "both"
            for s in srcs:
                if not _url_remote(s, rclone):
                    self.path("reads", s, "copy_source", recursive=recursive or verb == "sync")
            if not rd:
                self.path("writes", dst, "copy_dest", recursive=recursive or verb == "sync")
        elif verb in _SEND_VERBS:
            direction = "send"
            for o in ops:
                if not _url_remote(o, rclone) and _path_like(o):
                    self.path("reads", o, "copy_source")
            for k, a in enumerate(args):
                if a in ("-f", "--file", "--source") and k + 1 < len(args):
                    self.path("reads", args[k + 1], "copy_source")
        elif verb in _FETCH_VERBS:
            direction = "fetch"
        else:
            direction = "both"
        hosts = [_host_of(o) for o in ops if "://" in o]
        self.net(name, direction, hosts)

    def h_container(self, name: str, args: List[str]) -> None:
        global_arg = {"--context", "-c", "--config", "-H", "--host", "--log-level", "-l", "--url", "--connection"}
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in global_arg else 1
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1:]
        if sub in ("push", "pull"):
            _o, ops = _scan(rest)
            host = None
            if ops:
                first = ops[0].split("/", 1)
                if len(first) == 2 and ("." in first[0] or ":" in first[0] or first[0] == "localhost"):
                    host = first[0].split(":", 1)[0]
            return self.net(name, "send" if sub == "push" else "fetch", [host])
        if sub in ("run", "create", "exec", "build", "buildx", "compose", "container"):
            for k, a in enumerate(rest):
                v = None
                if a in ("-v", "--volume", "--mount", "--env-file", "-f", "--file") and k + 1 < len(rest):
                    v = rest[k + 1]
                elif a.startswith(("--volume=", "--mount=", "--env-file=", "--file=")):
                    v = a.split("=", 1)[1]
                if v is None:
                    continue
                if a.startswith("--mount"):
                    for part in v.split(","):
                        key, _, val = part.partition("=")
                        if key in ("source", "src") and val:
                            self.path("reads", val, recursive=True)
                elif a.startswith(("-v", "--volume")):
                    src = v.split(":", 1)[0]
                    if src.startswith(("/", "~", ".", "$")):
                        self.path("reads", src, recursive=True)
                else:
                    self.path("reads", v)
            return
        if sub == "cp":
            _o, ops = _scan(rest)
            if len(ops) == 2:
                s, d = ops
                if ":" not in s.split("/", 1)[0]:
                    self.path("reads", s, "copy_source", recursive=True)
                if ":" not in d.split("/", 1)[0]:
                    self.dest(self.path("writes", d, "copy_dest", recursive=True))

    def h_kubectl(self, name: str, args: List[str]) -> None:
        for k, a in enumerate(args):
            if a in ("-f", "--filename", "--kubeconfig") and k + 1 < len(args):
                self.path("reads", args[k + 1])
            elif a.startswith(("--filename=", "--kubeconfig=")):
                self.path("reads", a.split("=", 1)[1])

    def h_dns(self, name: str, args: List[str]) -> None:
        if name == "getent":
            if args and args[0] in ("hosts", "ahosts", "ahostsv4", "ahostsv6"):
                self.net(name, "send" if any(_carries(a) for a in args[1:]) else "fetch",
                         [_host_of(a) for a in args[1:]])
            return
        short = {"dig": "xptcqkbf", "host": "tcWNRm", "drill": "ckoprsSt", "ping": "cisSwWtIlpQmT",
                 "ping6": "cisSwWtIlpQmT", "nslookup": ""}.get(name, "")
        opts, ops = _scan(args, short)
        names = list(_vals(opts, "-q")) if name == "dig" else []
        for v in _vals(opts, "-f") if name == "dig" else []:
            self.path("reads", v)
        for o in ops:
            if o.startswith("+") or o.lower() in _DNS_TYPES:
                continue
            names.append(o[1:] if o.startswith("@") else o)
        if name == "dig":
            names = [o[1:] for o in ops if o.startswith("@")] + [x for x in names if not any(
                ("@" + x) == o for o in ops)]
        # A literal name is a lookup; a name built from a substitution or a
        # variable carries data out in the query.
        self.net(name, "send" if any(_carries(x) for x in names) else "fetch", [_host_of(x) for x in names])

    def h_mail(self, name: str, args: List[str]) -> None:
        opts, ops = _scan(args, "sacbrSfFiuA", {"to", "from", "attach", "server", "body", "header"})
        for v in _vals(opts, "-A") if name in ("mail", "mailx") else []:
            self.path("reads", v)
        for v in _vals(opts, "-a", "--attach", "-i"):
            if v and not v.startswith("@") and name in ("mail", "mailx", "mutt", "neomutt"):
                self.path("reads", v)
            elif v and v.startswith("@"):
                self.path("reads", v[1:])
        self.net(name, "send", [])

    def h_publish(self, name: str, args: List[str]) -> None:
        verb = _PUBLISH[name]
        ops = [a for a in args if not a.startswith("-")]
        if any(a in ("--dry-run", "--dryrun") for a in args):
            return
        if ops[:1] == [verb]:
            self.net(name, "send", [])
            if name not in self.f.publishes:
                self.f.publishes.append(name)
            if name in ("twine", "gem"):
                for o in ops[1:]:
                    self.path("reads", o)

    # -- after-handler checks --

    def _possible_net(self, c: Simple) -> None:
        if self.cmd_net:
            return
        reasons = set(c.runs_code)
        if "inline_code" in reasons:
            text = " ".join(c.argv[1:]).lower()
            if any(m in text for m in _NET_MARKERS):
                self.net(c.name, "unknown", [], "possible")
                return
        if c.stdin_code_unknown or reasons & {"stdin_code", "loads_library", "env_code"}:
            self.net(c.name, "unknown", [], "possible")

    def _env_reads(self, c: Simple, name: str, args: List[str]) -> None:
        if name in ("echo", "printf", "print"):
            self.env(_VAR_RE.findall(" ".join(args)))
        elif name == "printenv":
            names = [a for a in args if not a.startswith("-")]
            self.env(names or ["*"])
        elif name == "env" and all(a.startswith("-") for a in args):
            self.env(["*"])
        elif name in ("set", "export", "declare", "typeset") and (not args or args in (["-p"], ["-x"], ["-px"])):
            if name != "set" or not args:
                self.env(["*"])
        elif name == "compgen" and "-v" in args:
            self.env(["*"])
        if self.cmd_net and any(n.certainty == "yes" for n in self.f.network if n.span == self._span()):
            self.env(_VAR_RE.findall(" ".join(args)))

    # -- code from downloads --

    def _download(self, cmds: List[Simple]) -> None:
        level = 0  # 0 no, 1 unknown, 2 yes

        def raise_to(v: int) -> None:
            nonlocal level
            level = max(level, v)

        for c in cmds:
            reader = bool(c.reads_code_from) or "stdin_code" in c.runs_code
            if reader:
                src = list(c.reads_code_from or c.upstream)
                fetch_at = [k for k, nm in enumerate(src) if nm in _FETCHERS]
                if fetch_at:
                    between = src[fetch_at[-1] + 1:]
                    raise_to(2 if all(nm in _PASS for nm in between) else 1)
                elif c.stdin_code_unknown or "stdin_code" in c.runs_code:
                    raise_to(1)
            ups = list(c.upstream)
            up_fetch = [k for k, nm in enumerate(ups) if nm in _FETCHERS]
            if up_fetch:
                clean = all(nm in _PASS for nm in ups[up_fetch[-1] + 1:])
                level_run = 2 if clean else 1
                has_c = any(a in ("-c",) for a in c.argv[1:])
                text_runner = c.name == "eval" or c.name in _SOURCE or c.name_dynamic or (
                    c.name in _SHELLS and has_c)
                if "xargs" in c.wrappers:
                    # xargs passes the downloaded text as arguments: to -c (or eval) it is code.
                    if text_runner:
                        raise_to(level_run)
                    elif c.name in _SHELLS:
                        raise_to(1)
                elif c.name == "parallel":
                    cmd_words = [a for a in c.argv[1:] if not a.startswith("-")]
                    if not cmd_words or cmd_words[0] in _SHELLS or cmd_words[0] == "eval":
                        raise_to(level_run)
                elif text_runner and c.dynamic:
                    # a loop reading downloaded lines into a variable that eval or sh -c runs
                    raise_to(level_run)
                elif (c.name in _INTERP or c.name.startswith("python")) and any(
                        a in ("-c", "-e", "-E", "-r", "--eval") for a in c.argv[1:]):
                    raise_to(1)
            if c.name in _SHELLS | _SOURCE and (c.net_redirect or (self.pc.net_fd_opened and any(
                    r.op == "<&" for r in c.redirects))):
                raise_to(1)
            if c.name in _FETCHERS and not c.name_dynamic:
                child = c
                for _ in range(64):
                    if child.parent is None or not (0 <= child.parent < len(cmds)):
                        break
                    p = cmds[child.parent]
                    if child.via in ("$(", "`", "<(", ">(") and _runs_text(p):
                        raise_to(2)
                        break
                    child = p
        # A variable assigned from a download, then run as code.
        tainted = set()
        for a in self.pc.assignments:
            for k, c in enumerate(cmds):
                if c.name in _FETCHERS and c.parent is None and c.depth > 0 and a.start <= c.start < a.end:
                    tainted.add((a.name, a.command))
        for name, at in tainted:
            ref = re.compile(r"\$\{?" + re.escape(name) + r"\b")
            for k, c in enumerate(cmds):
                if k < at:
                    continue
                if (c.name_dynamic and c.argv and ref.search(c.argv[0])) or (
                        (c.name in _SHELLS | _INTERP or c.name == "eval") and any(ref.search(x) for x in c.argv[1:])
                        and ("-c" in c.argv or c.name == "eval")):
                    raise_to(2)
        if level < 1 and self._dynamic_after_fetch(cmds):
            raise_to(1)
        self.f.download_to_shell = ("no", "unknown", "yes")[level]

    def _dynamic_after_fetch(self, cmds: List[Simple]) -> bool:
        first = next((k for k, c in enumerate(cmds) if c.name in _FETCHERS), None)
        if first is None:
            return False
        return any(c.name_dynamic for c in cmds[first + 1:]) or any(
            c.name_dynamic and c.start >= cmds[first].start for c in cmds)

    def _ran_download(self, cmds: List[Simple]) -> None:
        out: List[str] = []
        for path, at in self.fetch_outputs:
            for k in range(at + 1, len(cmds)):
                c = cmds[k]
                hit = False
                if c.argv and "/" in c.argv[0]:
                    hit = resolve_path(c.argv[0], c, home=self.home_s) == path
                if not hit and (c.name in _SHELLS | _SOURCE or c.name in _INTERP or c.name.startswith("python")):
                    if "-c" not in c.argv[1:] and "-e" not in c.argv[1:]:
                        first = next((a for a in c.argv[1:] if not a.startswith("-")), None)
                        hit = first is not None and resolve_path(first, c, home=self.home_s) == path
                if hit and path not in out:
                    out.append(path)
        self.f.downloaded_then_run = out

    # -- known / unknown --

    def _known(self, cmds: List[Simple]) -> None:
        reasons: List[str] = []
        pc = self.pc
        if not pc.complete:
            reasons += ["incomplete: " + r for r in (pc.unmodelled or pc.notes or ["parse incomplete"])]
        fetch_seen = False
        for c in cmds:
            if c.name in _FETCHERS:
                fetch_seen = True
            if c.name_dynamic and (fetch_seen or c.via in ("-c", "eval")):
                reasons.append("dynamic command name after a download or in -c/eval")
            if c.home_changed:
                reasons.append("HOME changed")
            if c.argv and c.argv[0].startswith("="):
                reasons.append("leading = command lookup")
            if "toybox" in c.wrappers or c.name == "toybox":
                reasons.append("toybox applet")
            if c.name == "hash" and "-p" in c.argv:
                reasons.append("hash -p")
            if c.name == "enable" and any(a.startswith("-") and "f" in a for a in c.argv[1:]):
                reasons.append("enable -f")
        if self._dynamic_after_fetch(cmds):
            reasons.append("dynamic command name after a download or in -c/eval")
        for a in pc.assignments:
            n = a.name
            if n == "HOME":
                reasons.append("HOME changed")
            elif n in _ENV_CODE_VARS or n.startswith(("LD_", "DYLD_")):
                reasons.append(n + " changed")
            elif n == "PATH" and "$PATH" not in a.value and "${PATH}" not in a.value:
                reasons.append("PATH replaced")
        reasons = _dedupe(reasons)
        self.f.known = not reasons
        self.f.unknown_reasons = reasons


def _runs_text(p: Simple) -> bool:
    """True when ``p`` runs the text of a substitution in its argv as code."""
    if p.name_dynamic or p.feeds_shell:
        return True
    if p.name in ("eval",) or p.name in _SOURCE:
        return True
    if p.name in _SHELLS and ("-c" in p.argv or any(r.op == "<<<" for r in p.redirects)):
        return True
    if (p.name in _INTERP or p.name.startswith("python")) and any(a in ("-c", "-e") for a in p.argv[1:]):
        return True
    return False


def _url_base(u: str) -> Optional[str]:
    if "$" in u:
        return None
    try:
        path = urlsplit(u if "://" in u else "http://" + u).path
    except ValueError:
        return None
    base = path.rsplit("/", 1)[-1]
    return base or None


def _httpie_sep(item: str) -> Optional[str]:
    best, at = None, len(item) + 1
    for sep in (":=@", "=@", "==", ":=", "@", "=", ":"):
        k = item.find(sep)
        if 0 < k < at or (k == at and best and len(sep) > len(best)):
            best, at = sep, k
    return best


_HANDLERS = {
    "sed": _Facts.h_sed, "gsed": _Facts.h_sed, "perl": _Facts.h_perl, "jq": _Facts.h_jq, "yq": _Facts.h_jq,
    "gojq": _Facts.h_jq, "openssl": _Facts.h_openssl, "gpg": _Facts.h_gpg, "gpg2": _Facts.h_gpg,
    "ssh-keygen": _Facts.h_ssh_keygen, "source": _Facts.h_source, ".": _Facts.h_source, "dd": _Facts.h_dd,
    "tee": _Facts.h_tee, "truncate": _Facts.h_modify, "touch": _Facts.h_modify, "chmod": _Facts.h_modify,
    "chown": _Facts.h_modify, "chgrp": _Facts.h_modify, "mkdir": _Facts.h_modify, "rm": _Facts.h_delete,
    "rmdir": _Facts.h_delete, "unlink": _Facts.h_delete, "shred": _Facts.h_delete, "srm": _Facts.h_delete,
    "find": _Facts.h_find, "gfind": _Facts.h_find, "tar": _Facts.h_archive, "gtar": _Facts.h_archive,
    "bsdtar": _Facts.h_archive, "zip": _Facts.h_archive, "unzip": _Facts.h_archive, "7z": _Facts.h_archive,
    "7za": _Facts.h_archive, "crontab": _Facts.h_crontab, "launchctl": _Facts.h_launchctl,
    "systemctl": _Facts.h_systemctl, "test": _Facts.h_test, "[": _Facts.h_test,
    "curl": _Facts.h_curl, "wget": _Facts.h_wget, "http": _Facts.h_httpie, "https": _Facts.h_httpie,
    "xh": _Facts.h_httpie, "xhs": _Facts.h_httpie, "socat": _Facts.h_socat, "telnet": _Facts.h_telnet,
    "ssh": _Facts.h_ssh, "sftp": _Facts.h_sftp, "scp": _Facts.h_scp_rsync, "rsync": _Facts.h_scp_rsync,
    "ftp": _Facts.h_ftp, "lftp": _Facts.h_ftp, "websocat": _Facts.h_ws, "wscat": _Facts.h_ws,
    "git": _Facts.h_git, "gh": _Facts.h_gh, "kubectl": _Facts.h_kubectl, "oc": _Facts.h_kubectl,
}


# --- public API -------------------------------------------------------------------


def facts(command: str, *, cwd: Optional[str], home: Optional[str],
          project_root: Optional[str] = None) -> CommandFacts:
    """Plain facts about ``command``. ``cwd`` is the working folder when known;
    ``home`` the real home directory when known (None means unknown).
    ``project_root`` is accepted for callers and not used to resolve paths:
    a relative path with unknown ``cwd`` stays unresolved. Never raises."""
    if not isinstance(command, str):
        return CommandFacts(known=False, unknown_reasons=["input is not a string"])
    try:
        return _Facts(command, cwd, home).run()
    except Exception:  # noqa: BLE001 - the contract is "never raises"; unknown is the safe answer
        return CommandFacts(known=False, unknown_reasons=["facts error"], words=_words(command))


def _forms(p: str, home: Optional[str]) -> List[str]:
    out = [p]
    if home and home != "~":
        h = home.rstrip("/") or "/"
        if p == h or p.startswith(h + "/"):
            out.append("~" + p[len(h):])
        if p == "~" or p.startswith("~/"):
            out.append(expand_home(p, h))
    out += home_relative_forms(p)
    return _dedupe(out)


def _contains(d: str, pattern: str, d_glob: bool) -> bool:
    d = d.rstrip("/") or "/"
    if d == "/":
        return pattern.startswith(("/", "~", "$HOME", "${HOME}"))
    comps = pattern.split("/")
    for k in range(1, len(comps)):
        prefix = "/".join(comps[:k]) or "/"
        if glob_could_match(prefix, d) or (d_glob and glob_could_match(d, prefix)):
            return True
    return False


_FAST_MATCH = True


@functools.lru_cache(maxsize=128)
def _clean_patterns(patterns: Tuple) -> Tuple[str, ...]:
    return tuple(p for p in patterns if isinstance(p, str) and p)
_PATH_TEXT_LIMIT = 4096   # shell_paths._TEXT_LIMIT: longer text always takes the full comparison


@functools.lru_cache(maxsize=128)
def _prefilter(pats: Tuple[str, ...], home: Optional[str], case_insensitive: bool):
    forms: List[str] = []
    for pat in pats:
        forms += _forms(pat, home)
    if case_insensitive:
        forms = [f.lower() for f in forms]
    return literal_prefilter(tuple(dict.fromkeys(forms)))


_GLOB_START = re.compile(r"[*?\[{$\\]")


@functools.lru_cache(maxsize=128)
def _pattern_starts(pats: Tuple[str, ...], home: Optional[str], case_insensitive: bool):
    """The literal text each pattern form starts with (up to its first glob
    or variable), or None when one starts with a glob (no prefilter)."""
    starts = set()
    for pat in pats:
        for form in _forms(pat, home):
            form = expand_home(form, "~")
            m = _GLOB_START.search(form)
            lead = form[:m.start()] if m else form
            if not lead or lead == "/":
                return None
            starts.add(lead.lower() if case_insensitive else lead)
    return tuple(starts)


def _could_hold(text: str, starts: Tuple[str, ...]) -> bool:
    d = text.rstrip("/") or "/"
    if d == "/":
        return True
    return any(s.startswith(d) or d.startswith(s) for s in starts)


def path_matches(use: PathUse, patterns: Iterable[str], *, home: Optional[str],
                 case_insensitive: bool = False) -> bool:
    """True when ``use`` could refer to any of ``patterns`` (``~``-relative or
    absolute globs). A glob in the use is compared both ways. A directory
    use matches patterns inside it when the use is recursive or copies or
    archives the directory. An unresolved relative use is compared on path
    tails, as ``words_match`` does. ``case_insensitive`` compares lower-cased
    text (for macOS and Windows file systems)."""
    try:
        pats = list(_clean_patterns(patterns)) if isinstance(patterns, tuple) else \
            [p for p in patterns if isinstance(p, str) and p]
        if not pats or not isinstance(use.path, str) or not use.path:
            return False
        forms = _forms(use.path, home)
        dir_ok = use.recursive or use.how in ("copy_source", "archive")
        if _FAST_MATCH and not use.pattern and (
                use.resolved or rooted(use.path) or use.path.startswith("$HOME")):
            # One regex search rules out a path that holds none of the
            # literal text the patterns need (commands can name thousands).
            # A folder copied or read whole also needs a pattern under it:
            # its text and some pattern's literal start must be one prefix
            # of the other.
            pre = _prefilter(tuple(pats), home, case_insensitive)
            if pre is not None:
                # The same text glob_could_match compares: $HOME and ${HOME} read as ~.
                texts = [expand_home(f, "~") for f in forms]
                if case_insensitive:
                    texts = [t.lower() for t in texts]
                # One search over the forms joined by a newline (no pattern
                # text holds one), not one search per form.
                if all(len(t) <= _PATH_TEXT_LIMIT for t in texts) and not pre.search("\n".join(texts)):
                    if not dir_ok:
                        return False
                    starts = _pattern_starts(tuple(pats), home, case_insensitive)
                    if starts is not None and not any(_could_hold(t, starts) for t in texts):
                        return False
        for pat in pats:
            pforms = _forms(pat, home)
            for f in forms:
                for p in pforms:
                    a, b = (f.lower(), p.lower()) if case_insensitive else (f, p)
                    if glob_could_match(b, a):
                        return True
                    if use.pattern and glob_could_match(a, b):
                        return True
                    if dir_ok and _contains(a, b, use.pattern):
                        return True
        if not use.resolved and not rooted(use.path) and not use.path.startswith("$HOME"):
            words = [use.path] + ([use.raw] if use.raw and use.raw != use.path else [])
            if case_insensitive:
                words = [w.lower() for w in words]
                pats = [p.lower() for p in pats]
            return bool(words_match(words, pats))
        return False
    except Exception:  # noqa: BLE001 - never raises; a failure to compare is a possible match
        return True


@functools.lru_cache(maxsize=64)
def _last_component_fragments(pats: Tuple[str, ...]):
    """(patterns that have one, regex): for each pattern, the longest literal
    run of each brace alternative of its last path component. A pattern
    whose last component has an alternative with no literal text (``*``) is
    left out (every word is checked against it)."""
    from securevector.core.shell_paths import _BRACE_GROUP, _GLOB_RUN_SPLIT, _vars_to_any

    have, runs = set(), set()
    for pat in pats:
        comps = [x for x in pat.split("/") if x]
        if not comps or len(pat) > 512 or "\\" in pat:
            continue
        last = _vars_to_any(comps[-1])
        if set(last) <= set("*?") and len(comps) >= 2 and comps[-2] != "~":
            # "dir/*": every match (whole, or by the "dir/*" tail) holds "dir/".
            last = _vars_to_any(comps[-2]) + "/" + last
        alts = brace_expand(last)
        if alts is None:
            flat = last
            for _ in range(64):
                nxt = _BRACE_GROUP.sub("*", flat)
                if nxt == flat:
                    break
                flat = nxt
            alts = [flat]
        best = []
        for alt in alts:
            parts = [p for p in _GLOB_RUN_SPLIT.split(alt) if p]
            run = max(parts, key=len) if parts else ""
            if not run or "[" in run or "]" in run or run == "~":
                best = None
                break
            best.append(run)
        if best:
            have.add(pat)
            runs.update(best)
    if not runs:
        return frozenset(), None
    return frozenset(have), re.compile("|".join(re.escape(r) for r in sorted(runs, key=len, reverse=True)))


def words_match(words: Iterable[str], patterns: Iterable[str]) -> List[str]:
    """Patterns that any word could refer to. For ``known=False`` commands. A
    word matches when the whole pattern could match it, or when the pattern's
    last one or two components could match the end of the word on a
    component boundary (so ``id_rsa`` after ``cd ~/.ssh`` is found)."""
    ws = [w for w in words if isinstance(w, str) and w]
    pats = tuple(p for p in patterns if isinstance(p, str) and p)
    frags, rx = _last_component_fragments(pats)
    hot = ws
    if rx is not None and _FAST_MATCH:
        # A word can match a pattern (whole, or by its last one or two
        # components) only if it holds the literal text of the pattern's last
        # component: one regex search per word rules most words out (a long
        # here-document makes tens of thousands of words).
        hot = [w for w in ws if has_glob(w) or any(rx.search(f) for f in home_relative_forms(w))]
    out: List[str] = []
    for pat in pats:
        comps = [x for x in pat.split("/") if x]
        tails = []
        if comps and comps[-1] not in ("~",) and not set(comps[-1]) <= set("*?"):
            tails.append(comps[-1])
        if len(comps) >= 2 and comps[-2] != "~":
            tails.append("/".join(comps[-2:]))
        found = False
        for w in (hot if pat in frags else ws):
            for wf in home_relative_forms(w):
                if glob_could_match(pat, wf):
                    found = True
                elif any(glob_could_match(t, wf) or glob_could_match("*/" + t, wf) for t in tails):
                    found = True
                elif has_glob(wf) and (rooted(wf) or wf.startswith("$HOME")) and glob_could_match(wf, pat):
                    found = True
                if found:
                    break
            if found:
                break
        if found:
            out.append(pat)
    return out


def under(path: str, root: str) -> Optional[bool]:
    """True when ``path`` is ``root`` or inside it, after normalising both;
    None when that cannot be decided from the text (a relative or unresolved
    path, or one side ``~``-relative and the other absolute)."""
    if not isinstance(path, str) or not isinstance(root, str) or not path or not root:
        return None
    if not rooted(path) or not rooted(root) or "$" in path or "$" in root:
        return None
    p, r = norm(path), norm(root)
    if not is_resolved(p) or not is_resolved(r):
        return None
    if r == "/":
        return True
    if p[0] != r[0]:
        return None
    r = r.rstrip("/")
    return p == r or p.startswith(r + "/")
