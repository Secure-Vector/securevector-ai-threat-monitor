"""
Shared shell command parser.

Turns one POSIX-shell command string into a flat list of simple commands, in
the order a shell would run them, after unwrapping separators and pipelines,
compound commands, wrapper commands, code run from an argument (nested
shells, ``eval``, ``trap``, ``watch``, ``-c STRING``, here-docs or known text
piped into a shell, ``find -exec``, ``parallel``, ``ssh HOST CMD``,
``docker|podman|nerdctl run|exec``, ``kubectl exec``) and command, backtick,
arithmetic and process substitutions.

Modelled or unknown: the parser models a fixed set of constructs exactly.
Anything outside that set (function and alias definitions, ``case``,
``select``, arrays, a named ``coproc``, ``[[`` away from command position,
unknown options on a wrapper, container or ``ssh`` command, a here-doc it
cannot attribute, ``eval`` or ``source`` of a dynamic argument, and similar)
sets ``complete=False`` and adds a reason to ``ParsedCommand.unmodelled``.
Callers treat an incomplete parse as unknown, never as safe, and can fall back
to ``flat_words`` to look for sensitive words in the raw text.

Code the parser does not look inside (interpreter one-liners, script files,
options that run a command, build tools, package scripts) is named in
``Simple.runs_code``; where that code is shell, it is also parsed as nested
commands.

The parser is text only: no filesystem, environment or subprocess access. It
is a linear single-pass tokenizer followed by a structure pass, with a bound
on nested re-reading, and it never raises.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from securevector.core.shell_paths import (
    brace_expand as _brace_expand,
    expand_home as _expand_home,
    glob_could_match,
    has_glob,
    home_form as _home_form,
    home_relative_forms,
    is_resolved,
    norm as _norm,
    resolve_path,
    rooted as _rooted,
    tilde_user as _tilde_user,
)

__all__ = [
    "INSPECT_CODE_REASONS",
    "ROUTINE_CODE_REASONS",
    "Assignment",
    "ParsedCommand",
    "Redirect",
    "Simple",
    "flat_words",
    "glob_could_match",
    "has_glob",
    "home_relative_forms",
    "is_resolved",
    "parse",
    "resolve_path",
]


# --- public data ------------------------------------------------------------------


@dataclass
class Redirect:
    """One redirect. ``op`` is one of ``>``, ``>>``, ``<``, ``2>``, ``2>>``,
    ``N>``, ``&>``, ``&>>``, ``>&`` (fd duplication, target is the fd),
    ``<&``, ``<>``, ``<<`` (here-doc; ``target`` is the delimiter and
    ``body`` the text), ``<<<`` (here-string)."""

    op: str
    target: str
    fd: Optional[int] = None
    body: Optional[str] = None


@dataclass
class Simple:
    """One simple command after unwrapping."""

    argv: List[str] = field(default_factory=list)
    name: str = ""
    wrappers: List[str] = field(default_factory=list)
    depth: int = 0
    pipeline: int = 0
    position: int = 0
    stdin_from: Optional[str] = None
    stdout_to: Optional[str] = None
    cwd: Optional[str] = None
    redirects: List[Redirect] = field(default_factory=list)
    # Redirects written on an enclosing compound ("{ ...; } > f"), outermost last.
    group_redirects: List[Redirect] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    dynamic: bool = False
    name_dynamic: bool = False
    # Substitution kinds present in argv or redirect targets: "$(", "`", "<(", ">(".
    subst: List[str] = field(default_factory=list)
    # Names of every earlier command in the same pipeline, in order.
    upstream: List[str] = field(default_factory=list)
    # Names of commands whose output this command reads through "<(...)".
    inputs: List[str] = field(default_factory=list)
    # Index in ParsedCommand.commands of the command this one was found in, and how.
    parent: Optional[int] = None
    via: Optional[str] = None
    remote: bool = False          # runs on another host or in a container
    home_changed: bool = False    # HOME was changed earlier in the command line
    # Reasons this command runs code the parser does not read (see module doc).
    runs_code: List[str] = field(default_factory=list)
    feeds_shell: bool = False     # this command's output is read as code by a shell
    # For a shell (or source) reading code from stdin or "<(...)": the commands
    # that produce that code, and whether its text is unknown.
    reads_code_from: List[str] = field(default_factory=list)
    stdin_code_unknown: bool = False
    net_redirect: bool = False    # an argument or redirect names /dev/tcp/... or /dev/udp/...
    start: int = 0               # span in the original text; for code taken
    end: int = 0                  # from an argument, the argument's span
    source: str = field(default="", repr=False, compare=False)

    @property
    def text(self) -> str:
        return self.source[self.start:self.end]


@dataclass
class Assignment:
    """A variable set anywhere in the command line (``a=1``, ``export``,
    ``read``, ``for NAME in``, ``${NAME:=x}``, ``unset``, ``env NAME=x``...).
    ``standalone`` is True for a shell variable, False for a prefix on one
    command. ``command`` is the index the next emitted command gets."""

    name: str
    value: str
    standalone: bool
    depth: int
    start: int
    end: int
    command: int


@dataclass
class ParsedCommand:
    commands: List[Simple] = field(default_factory=list)
    complete: bool = True
    notes: List[str] = field(default_factory=list)
    assignments: List[Assignment] = field(default_factory=list)
    # True when a variable that changes what runs or where is set (HOME, PATH,
    # IFS, CDPATH, ENV, BASH_ENV, PYTHONPATH, NODE_OPTIONS, GIT_SSH_COMMAND,
    # GIT_CONFIG_*, LD_*, DYLD_* ...).
    env_tampered: bool = False
    # Why the parse is incomplete because a construct is outside the model.
    unmodelled: List[str] = field(default_factory=list)
    # True when "exec N<>/dev/tcp/..." (or udp) opened a network fd that later
    # commands may read or write through "<&N" / ">&N".
    net_fd_opened: bool = False


# --- runs_code reasons ------------------------------------------------------------

# Everyday ways of running a project's own code: callers usually allow these.
ROUTINE_CODE_REASONS = frozenset({"package_script", "build_tool", "module", "script_file", "xargs"})
# Code the parser did not read and a caller should look at.
INSPECT_CODE_REASONS = frozenset({
    "inline_code", "stdin_code", "ssh_command_option", "git_command_config", "rsync_shell", "tar_command",
    "nc_exec", "socat_exec", "terminal_mux", "dash_c", "editor_command", "find_exec", "find_delete",
    "container_health_cmd", "loads_library", "env_code",
})


# --- tables -----------------------------------------------------------------------

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "yash", "fish", "csh", "tcsh"})
_OPENERS = frozenset({"{", "if", "while", "until", "for", "select", "case", "function"})
_CLOSERS = frozenset({"}", "then", "else", "elif", "fi", "do", "done", "esac"})
_CMD_START_WORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "coproc"})
_DECLARERS = frozenset({"export", "declare", "typeset", "local", "readonly"})
_SENSITIVE = frozenset({"HOME", "PATH", "IFS", "CDPATH", "ENV", "BASH_ENV", "PYTHONPATH", "NODE_OPTIONS",
                        "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXEC_PATH", "PROMPT_COMMAND", "ZDOTDIR",
                        "PWD", "OLDPWD"})
_SENSITIVE_PREFIXES = ("LD_", "DYLD_", "GIT_CONFIG_")
_SYSTEM_DIRS = frozenset({"/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/usr/local/sbin",
                          "/opt/homebrew/bin", "/opt/local/bin"})
_PASS_THROUGH = frozenset({"tee"})   # anything else upstream of a shell makes its code unknown
_ENV_CODE_VARS = frozenset({"PROMPT_COMMAND", "BASH_ENV", "ENV", "ZDOTDIR"})
_BUILD_TOOLS = frozenset({"make", "gmake", "ninja", "just", "task", "gradle", "gradlew", "mvn", "mvnw", "rake",
                          "tox", "nox", "pytest", "py.test"})
_YARN_PNPM_BUILTINS = frozenset({
    "add", "install", "i", "remove", "rm", "uninstall", "upgrade", "up", "update", "init", "info", "why",
    "config", "cache", "global", "link", "ln", "unlink", "login", "logout", "publish", "version", "list", "ls",
    "ll", "outdated", "audit", "licenses", "pack", "owner", "team", "tag", "import", "workspaces", "workspace",
    "set", "plugin", "constraints", "dedupe", "explain", "npm", "rebuild", "policies", "bin", "check", "help",
    "autoclean", "store", "prune", "fetch", "patch", "patch-commit", "root", "env", "setup", "server", "deploy",
    "doctor",
})
_VIM = frozenset({"vim", "vi", "nvim", "view", "ex", "gvim", "vimdiff", "rvim"})

# Commands whose -c option is not shell code.
_NOT_SHELL_C = frozenset({
    "git", "gcc", "cc", "clang", "clang++", "g++", "c++", "tar", "bsdtar", "gtar", "gzip", "gunzip", "pigz",
    "bzip2", "xz", "zstd", "lz4", "cut", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "uniq", "ls",
    "cp", "du", "df", "stat", "date", "sort", "cat", "ps", "top", "ping", "ping6", "od", "hexdump", "file",
    "tr", "fold", "split", "nl", "pr", "awk", "gawk", "sed", "perl", "ruby", "node", "php", "lua", "java",
    "javac", "go", "rustc", "ffmpeg", "convert", "magick", "zip", "unzip", "7z", "base64", "openssl",
    "ssh-keygen", "curl", "wget", "psql", "mysql", "sqlite3", "redis-cli", "kubectl", "make", "cmake",
    "socat", "truncate", "fallocate", "shuf", "xxd", "iconv", "column", "jq", "yq", "less", "more", "diff",
    "cmp", "pgrep", "pkill", "killall", "ln", "mv", "rm", "mkdir", "chmod", "chown", "install", "scp",
    "sftp", "expect", "taskset", "docker", "podman", "nerdctl", "ssh", "nc", "ncat", "netcat", "rsync",
    "pwsh", "powershell",
}) | _VIM


@dataclass(frozen=True)
class _Wrap:
    short_arg: str = ""                # short options that take an argument
    long_arg: frozenset = frozenset()  # long options that take an argument
    positionals: int = 0               # positional arguments before the command
    assign: bool = False               # VAR=value allowed before the command
    shell_c: bool = False              # a -c option means "run this string"
    flags: str = ""                    # short options without an argument
    long_flags: frozenset = frozenset()
    long_any: bool = False             # accept any long option (as a flag, or with =)
    any_short: bool = False            # accept any short option as a flag
    opt_attached: str = ""             # short options whose argument is optional and attached
    sub: str = ""                      # required sub-command word ("launchctl asuser")
    dash: bool = False                 # a lone "-" is an option


def _w(short_arg="", long_arg=(), **kw) -> _Wrap:
    if "long_flags" in kw:
        kw["long_flags"] = frozenset(kw["long_flags"]) | {"help", "version"}
    else:
        kw["long_flags"] = frozenset({"help", "version"})
    return _Wrap(short_arg, frozenset(long_arg), **kw)


_TIMEOUT = _w("sk", {"signal", "kill-after"}, positionals=1, flags="v",
              long_flags={"preserve-status", "foreground", "verbose"})
_PROXYCHAINS = _w("f", flags="q")
_WRAPPERS = {
    "timeout": _TIMEOUT,
    "gtimeout": _TIMEOUT,
    "time": _w("fo", {"format", "output"}, flags="pqva", long_flags={"portability", "append", "verbose", "quiet"}),
    "nice": _w("n", {"adjustment"}, flags="0123456789"),
    "nohup": _w(),
    "env": _w("uCSP", {"unset", "chdir", "split-string"}, assign=True, flags="i0v", dash=True,
              long_flags={"ignore-environment", "null", "debug", "ignore-signal", "default-signal",
                          "block-signal", "list-signal-handling"}),
    "sudo": _w("ugCDprtUTR", {"user", "group", "close-from", "chdir", "prompt", "role", "type", "other-user",
                              "command-timeout", "chroot", "host"}, assign=True, flags="AbEeHhiKklnPSsVv",
               long_flags={"preserve-env", "login", "shell", "non-interactive", "background", "stdin",
                           "set-home", "reset-timestamp", "remove-timestamp", "askpass", "edit", "list",
                           "validate", "bell", "preserve-groups"}),
    "doas": _w("uC", flags="nsL"),
    "command": _w(flags="pvV"),
    "exec": _w("a", flags="cl"),
    "builtin": _w(),
    "stdbuf": _w("ioe", {"input", "output", "error"}),
    "xargs": _w("IdEnLPsa", {"max-args", "max-procs", "max-lines", "delimiter", "arg-file", "max-chars",
                             "process-slot-var"}, flags="0rtpxo", opt_attached="eil",
                long_flags={"null", "no-run-if-empty", "verbose", "interactive", "exit", "open-tty",
                            "show-limits", "replace", "eof"}),
    "watch": _w("nq", {"interval"}, flags="bcCdeghptvxw",
                long_flags={"beep", "color", "no-color", "differences", "errexit", "chgexit", "exec",
                            "no-title", "precise", "no-wrap", "no-linewrap"}),
    "caffeinate": _w("tw", flags="dimsu"),
    "setsid": _w(flags="cfw", long_flags={"ctty", "fork", "wait"}),
    "ionice": _w("cnpPu", {"class", "classdata", "pid", "pgid", "uid"}, flags="t", long_flags={"ignore"}),
    "noglob": _w(),
    "nocorrect": _w(),
    "busybox": _w(),
    "toybox": _w(),
    "unbuffer": _w(flags="p"),
    "chronic": _w(flags="evE"),
    "firejail": _w(long_any=True),
    "strace": _w("oepsuEabOPXIS", flags="cCdDfFhiqrtTvVwxyYzZk", long_any=True),
    "ltrace": _w("oepsuanlxAFDw", flags="bcCfhiLrStTV", long_any=True),
    "flock": _w("wE", {"timeout", "conflict-exit-code"}, positionals=1, shell_c=True, flags="sxunoFeh",
                long_flags={"shared", "exclusive", "unlock", "nonblock", "close", "no-fork", "verbose", "nb"}),
    "chroot": _w("", {"userspec", "groups"}, positionals=1, long_flags={"skip-chdir"}),
    "runuser": _w("ugGsw", shell_c=True, flags="lmpPf", long_any=True),
    "taskset": _w("", positionals=1, flags="acphV", long_flags={"all-tasks", "cpu-list", "pid"}),
    "numactl": _w("imNCpPw", flags="lsHabS", long_any=True),
    "chrt": _w("TPD", positionals=1, flags="bforidRamve", long_any=True),
    "cpulimit": _w("lpe", flags="zivkrq", long_any=True),
    "prlimit": _w("po", long_any=True),
    "systemd-run": _w("pEMHu", flags="trqGPSdh", long_any=True),
    "launchctl": _w(positionals=1, sub="asuser"),
    "arch": _w(assign=True, any_short=True),
    "unshare": _w("SGRw", flags="muinpUCTfrcl", long_any=True),
    "nsenter": _w("tSG", flags="muinpUCTaFrwe", long_any=True),
    "setpriv": _w(flags="dh", long_any=True),
    "proot": _w("rbmwqkv", flags="0", long_any=True),
    "fakeroot": _w("lsi", flags="uhv", long_any=True),
    "faketime": _w(positionals=1, flags="mf", long_any=True),
    "torsocks": _w("uapP", flags="idqh", long_any=True),
    "proxychains": _PROXYCHAINS,
    "proxychains4": _PROXYCHAINS,
    "tsocks": _w(),
    "rlwrap": _w("bCDefFgHlmMOpPqsStwz", flags="acArRiInNvhUX", long_any=True),
}

_SSH_ARG = frozenset("BbcDEeFIiJLlmOoPpQRSWw")
_SSH_FLAG = frozenset("46AaCfGgKkMNnqsTtVvXxYy")
_SSH_CODE_KEYS = frozenset({"proxycommand", "localcommand", "knownhostscommand"})
_PARALLEL_ARG = "jSaNnPIdELs"
_CONTAINER_GLOBAL_ARG = frozenset({"--context", "-c", "--config", "-H", "--host", "--log-level", "-l",
                                   "--tlscacert", "--tlscert", "--tlskey", "--namespace", "-n", "--address",
                                   "--root", "--url", "--connection"})
_CONTAINER_GLOBAL_FLAG = frozenset({"-D", "--debug", "--tls", "--tlsverify", "-v", "--version", "--remote"})
_CONTAINER_ARG = frozenset({
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user",
    "--network", "--net", "--entrypoint", "-h", "--hostname", "-l", "--label", "--mount", "--env-file",
    "--platform", "--cpus", "-m", "--memory", "--restart", "--add-host", "--cap-add", "--cap-drop", "--device",
    "--dns", "--gpus", "--ipc", "--pid", "--security-opt", "--tmpfs", "--ulimit", "--shm-size", "--log-driver",
    "--log-opt", "--runtime", "--pull", "--stop-signal", "--stop-timeout", "--group-add", "--link", "--expose",
    "--label-file", "--cidfile", "--health-cmd", "--health-interval", "--health-retries", "--health-timeout",
    "--detach-keys", "--volumes-from", "--cpuset-cpus", "--memory-swap", "--userns", "--uts", "--cgroupns",
    "--network-alias", "--mac-address", "--ip", "--sysctl", "-a", "--attach", "--cpu-shares", "-c",
})
_CONTAINER_FLAG = frozenset({"-d", "-i", "-t", "-P", "-q", "--rm", "--privileged", "--init", "--read-only",
                             "--detach", "--interactive", "--tty", "--no-healthcheck", "--oom-kill-disable",
                             "--publish-all", "--sig-proxy", "--disable-content-trust", "--quiet"})
_KUBECTL_GLOBAL_ARG = frozenset({"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s",
                                 "--server", "--request-timeout"})
_KUBECTL_EXEC_ARG = frozenset({"-c", "--container", "-n", "--namespace", "-f", "--filename",
                               "--pod-running-timeout"})
_KUBECTL_EXEC_FLAG = frozenset({"-i", "-t", "--stdin", "--tty", "-q", "--quiet"})
_GIT_CODE_KEYS = frozenset({"core.pager", "core.sshcommand", "core.editor", "core.hookspath", "core.fsmonitor",
                            "core.askpass", "sequence.editor", "diff.external", "gpg.program",
                            "credential.helper", "core.gitproxy"})
_GIT_SHELL_KEYS = frozenset({"core.pager", "core.sshcommand", "core.editor", "sequence.editor",
                             "diff.external", "core.gitproxy"})
_TMUX_RUN = frozenset({"new", "new-session", "new-window", "neww", "split-window", "splitw", "send-keys",
                       "send", "run-shell", "run", "respawn-pane", "respawnp", "respawn-window", "respawnw",
                       "pipe-pane", "pipep", "display-popup", "popup", "if-shell", "if"})
_PACKAGE_RUN = {
    "npm": frozenset({"run", "run-script", "test", "t", "start", "restart", "stop", "exec", "x", "install-test",
                      "it"}),
    "pnpm": frozenset({"run", "exec", "dlx", "test", "start"}),
    "yarn": frozenset({"run", "exec", "dlx", "test", "start"}),
    "bun": frozenset({"run", "x"}),
    "pipx": frozenset({"run"}),
    "uv": frozenset({"run"}),
    "poetry": frozenset({"run"}),
    "deno": frozenset({"task"}),
}

_META = frozenset(" \t\n;&|<>()$`'\"")
_WORD_SPECIAL = frozenset(" \t\n;&|()<>\\'\"$`")
_IDENT_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_IDENT = _IDENT_START | frozenset("0123456789")
_ASCII_DIGITS = frozenset("0123456789")
_NEST_CAP = 64      # recursion guard for nested expansions inside one lexer
_PAREN_CAP = 32     # compound nesting guard for the structure pass
_WRAP_CAP = 16
_PIPE_CAP = 256     # pipeline elements tracked by name
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
         "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_BACKTICK_UNESCAPE = re.compile(r"\\([`\\$])")
_HEREDOC_UNESCAPE = re.compile(r"\\([`\\$\n])")
_PARAM_ASSIGN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=")
_AWK_CODE = re.compile(r"system\s*\(|\|\s*(?:getline|\")|\"\s*\|")
_SED_CODE = re.compile(r"(?:^|[;\n{}/|#,:])\s*[0-9$]*\s*[eEwW](?:\s|$|[;}])")
_STDIN_OPS = frozenset({"<", "<<", "<<<", "<&", "<>"})


def _ascii_int(text: str) -> bool:
    return bool(text) and all(ch in _ASCII_DIGITS for ch in text)


def _sensitive(name: str) -> bool:
    return name in _SENSITIVE or name.startswith(_SENSITIVE_PREFIXES)


# --- context ----------------------------------------------------------------------


class _Ctx:
    def __init__(self, source: str, max_depth: int, max_commands: int, home: str, budget: int):
        self.source = source
        self.max_depth = max_depth
        self.max_commands = max_commands
        self.home = home
        self.budget = budget
        self.commands: List[Simple] = []
        self.assignments: List[Assignment] = []
        self.env_tampered = False
        self.complete = True
        self.notes: List[str] = []
        self.unmodelled: List[str] = []
        self.full = False
        self.pipelines = 0
        self.nest = 0
        self.index_of: Dict[int, int] = {}
        self.out_links: Dict[int, List[int]] = {}
        self.stdin_shells: set = set()
        self.stdin_text: Dict[int, object] = {}
        self.net_fd_opened = False

    def fail(self, note: str) -> None:
        self.complete = False
        self.note(note)

    def unmodel(self, reason: str) -> None:
        if reason not in self.unmodelled and len(self.unmodelled) < 32:
            self.unmodelled.append(reason)
        self.fail(reason)

    def note(self, note: str) -> None:
        if note not in self.notes and len(self.notes) < 32:
            self.notes.append(note)

    def add(self, simple: Simple) -> bool:
        if self.full:
            return False
        if len(self.commands) >= self.max_commands:
            self.full = True
            self.fail("more commands than max_commands")
            return False
        self.index_of[id(simple)] = len(self.commands)
        self.commands.append(simple)
        return True

    def assign(self, name: str, value: str, standalone: bool, depth: int, span: Tuple[int, int]) -> None:
        if len(self.assignments) < 4 * self.max_commands:
            self.assignments.append(Assignment(name, value, standalone, depth, span[0], span[1],
                                               len(self.commands)))
        if _sensitive(name):
            self.env_tampered = True
            self.note(f"{name} assigned")


# --- tokenizer --------------------------------------------------------------------


class _Sub:
    __slots__ = ("kind", "tokens", "raw")

    def __init__(self, kind, tokens, raw):
        self.kind = kind
        self.tokens = tokens
        self.raw = raw


class _Word:
    __slots__ = ("parts", "value", "quoted", "special", "lit_prefix", "dynamic", "glob", "subs", "assigns",
                 "start", "end", "_brace", "_comma", "_lb")

    def __init__(self):
        self.parts: List[str] = []
        self.value = ""
        self.quoted = False
        self.special = False
        self.lit_prefix = 0
        self.dynamic = False
        self.glob = False
        self.subs: List[_Sub] = []
        self.assigns: List[str] = []
        self.start = self.end = 0
        self._brace = self._comma = self._lb = False

    def lit(self, chunk: str) -> None:
        self.parts.append(chunk)
        if not self.special:
            self.lit_prefix += len(chunk)
        if "*" in chunk or "?" in chunk:
            self.glob = True
        if "[" in chunk:
            self._lb = True
        if self._lb and "]" in chunk:
            self.glob = True
        if "{" in chunk:
            self._brace = True
        if "," in chunk or ".." in chunk:
            self._comma = True

    def quote(self, text: str) -> None:
        self.parts.append(text)
        self.special = True
        self.quoted = True

    def expansion(self, raw: str) -> None:
        self.parts.append(raw)
        self.special = True
        self.dynamic = True

    def finish(self) -> "_Word":
        self.value = "".join(self.parts)
        self.parts = []
        if self._brace and self._comma:
            self.glob = True
        return self

    def fd_candidate(self) -> bool:
        text = "".join(self.parts)
        return not self.special and len(text) < 4 and _ascii_int(text)

    def plain(self) -> "_Word":
        """A copy without its substitutions (already run by the holder)."""
        w = _Word()
        for name in ("value", "quoted", "special", "lit_prefix", "dynamic", "glob", "start", "end"):
            setattr(w, name, getattr(self, name))
        return w


class _RTok:
    __slots__ = ("op", "fd", "target", "heredoc", "strip_tabs", "body", "processed", "body_span",
                 "body_subs", "start", "end")

    def __init__(self, op, fd, start, end):
        self.op = op
        self.fd = fd
        self.target: Optional[_Word] = None
        self.heredoc = op == "<<"
        self.strip_tabs = False
        self.body: Optional[str] = None
        self.processed: Optional[str] = None
        self.body_span: Tuple[int, int] = (start, end)
        self.body_subs: List[_Sub] = []
        self.start = start
        self.end = end


class _Lexer:
    """Single-pass tokenizer. Produces _Word, _RTok and operator strings
    (";", "&", "&&", "||", "|", "|&", "\\n", "(", ")", ";;").

    ``base`` is the span in the original command that every token gets when
    this lexer reads derived text (an unescaped or joined argument)."""

    def __init__(self, s: str, depth: int, ctx: _Ctx, nest: int = 0,
                 base: Optional[Tuple[int, int]] = None):
        self.s = s
        self.n = len(s)
        self.i = 0
        self.depth = depth
        self.ctx = ctx
        self.nest = nest
        self.base = base

    def _span(self, a: int, b: int) -> Tuple[int, int]:
        return self.base if self.base is not None else (a, b)

    def _region(self, a: int, b: int) -> "_Lexer":
        """A lexer over ``s[a:b]`` of the same text, keeping offsets."""
        lx = _Lexer(self.s, self.depth, self.ctx, self.nest + 1, self.base)
        lx.i, lx.n = a, b
        return lx

    def run(self) -> list:
        return self._tokens(False)

    # main loop

    def _tokens(self, in_sub: bool) -> list:
        s, n, ctx = self.s, self.n, self.ctx
        toks: list = []
        word: Optional[_Word] = None
        wstart = 0
        want: Optional[_RTok] = None
        pending: List[_RTok] = []
        opened = 0
        at_cmd = True
        in_test = False

        def start_word():
            nonlocal word, wstart
            word = _Word()
            wstart = self.i

        def flush():
            nonlocal word, want, at_cmd, in_test
            if word is None:
                return
            w = word.finish()
            word = None
            w.start, w.end = self._span(wstart, self.i)
            if want is not None:
                want.target = w
                want.end = w.end
                if want.heredoc:
                    pending.append(want)
                want = None
                at_cmd = False
                return
            toks.append(w)
            if in_test:
                if not w.special and w.value == "]]":
                    in_test = False
                return
            if not w.special and w.value == "[[":
                if at_cmd:
                    in_test, at_cmd = True, False
                    return
                ctx.unmodel("[[ outside command position")
            at_cmd = at_cmd and not w.special and w.value in _CMD_START_WORDS

        def op(tok):
            nonlocal at_cmd, in_test
            if in_test:
                ctx.unmodel("[[ without ]]")
                in_test = False
            toks.append(tok)
            at_cmd = True

        def word_of(text):
            flush()
            w = _Word()
            w.lit(text)
            w.finish()
            w.start, w.end = self._span(self.i, self.i + len(text))
            toks.append(w)
            self.i += len(text)

        def no_target():
            nonlocal want
            if want is not None:
                ctx.fail("redirect without a target")
                want = None

        while self.i < n:
            c = s[self.i]
            if c == " " or c == "\t":
                flush()
                self.i += 1
                continue
            if c == "\\" and self.i + 1 < n and s[self.i + 1] == "\n":
                self.i += 2
                continue
            if c == "\n":
                flush()
                no_target()
                op("\n")
                self.i += 1
                if pending:
                    self._read_heredocs(pending)
                    pending = []
                continue
            if c == "#" and word is None:
                j = s.find("\n", self.i, n)
                self.i = n if j < 0 else j
                continue
            nxt = s[self.i + 1] if self.i + 1 < n else ""
            if in_test:
                if (c == "&" and nxt == "&") or (c == "|" and nxt == "|"):
                    word_of(c + nxt)
                    continue
                if c in "<>()" and not (c in "<>" and nxt == "("):
                    word_of(c)
                    continue
            if c == ")":
                flush()
                no_target()
                self.i += 1
                if in_sub and opened == 0:
                    if in_test:
                        ctx.unmodel("[[ without ]]")
                    self._finish_heredocs(pending)
                    return toks
                opened = max(0, opened - 1)
                op(")")
                continue
            if c == "(":
                flush()
                no_target()
                op("(")
                opened += 1
                self.i += 1
                continue
            if (c == "<" or c == ">") and nxt == "(":
                if word is None:
                    start_word()
                self._subst(word, c + "(", self.i)
                continue
            if c == "&" and nxt == ">":
                flush()
                no_target()
                op_text = "&>>" if s.startswith("&>>", self.i) else "&>"
                a, b = self._span(self.i, self.i + len(op_text))
                self.i += len(op_text)
                want = _RTok(op_text, None, a, b)
                toks.append(want)
                continue
            if c == "<" or c == ">":
                fd = None
                if word is not None and word.fd_candidate():
                    fd = int("".join(word.parts))
                    word = None
                else:
                    flush()
                no_target()
                want = self._redir(fd)
                toks.append(want)
                continue
            if c in ";&|":
                flush()
                no_target()
                if c == ";":
                    if s.startswith(";;&", self.i):
                        op_text = ";;&"
                    elif nxt == ";" or nxt == "&":
                        op_text = c + nxt
                    else:
                        op_text = ";"
                elif c == "&":
                    op_text = "&&" if nxt == "&" else "&"
                else:
                    op_text = "||" if nxt == "|" else ("|&" if nxt == "&" else "|")
                self.i += len(op_text)
                op(";;" if op_text in (";;", ";&", ";;&") else op_text)
                continue
            if word is None:
                start_word()
            self._word_char(word)

        flush()
        no_target()
        if in_test:
            ctx.unmodel("[[ without ]]")
        self._finish_heredocs(pending)
        if in_sub:
            ctx.fail("unterminated substitution")
        return toks

    def _finish_heredocs(self, pending: List[_RTok]) -> None:
        for rt in pending:
            if rt.body is None:
                rt.body = rt.processed = ""
                self.ctx.unmodel("here-doc without a body")

    def _redir(self, fd: Optional[int]) -> _RTok:
        s, i = self.s, self.i
        strip = False
        if s.startswith("<<<", i):
            op = "<<<"
        elif s.startswith("<<-", i):
            op, strip = "<<-", True
        else:
            for op in ("<<", "<&", "<>", ">>", ">&", ">|", "<", ">"):
                if s.startswith(op, i):
                    break
        self.i = i + len(op)
        a, b = self._span(i, self.i)
        rt = _RTok("<<" if op == "<<-" else (">" if op == ">|" else op), fd, a, b)
        rt.strip_tabs = strip
        return rt

    def _read_heredocs(self, pending: List[_RTok]) -> None:
        s, n = self.s, self.n
        for rt in pending:
            delim = rt.target.value if rt.target is not None else ""
            lines: List[str] = []
            found = False
            body_start = body_end = self.i
            while self.i < n:
                j = s.find("\n", self.i, n)
                end = n if j < 0 else j
                line = s[self.i:end]
                line_start = self.i
                self.i = n if j < 0 else j + 1
                if rt.strip_tabs:
                    line = line.lstrip("\t")
                if line == delim:
                    found = True
                    body_end = line_start
                    break
                lines.append(line)
                body_end = self.i
            if not found:
                self.ctx.unmodel("here-doc not terminated")
            rt.body = "\n".join(lines) + ("\n" if lines else "")
            rt.body_span = self._span(body_start, body_end)
            quoted = rt.target is not None and rt.target.quoted
            if quoted or not rt.body:
                rt.processed = rt.body
                continue
            # Unquoted delimiter: the outer shell expands the body first.
            rt.processed = _HEREDOC_UNESCAPE.sub(lambda m: "" if m.group(1) == "\n" else m.group(1), rt.body)
            if self.nest < _NEST_CAP:
                scratch = _Word()
                self._region(body_start, body_end)._dq(scratch, None)
                rt.body_subs = scratch.subs

    # words

    def _word_char(self, w: _Word) -> None:
        s, n, i = self.s, self.n, self.i
        c = s[i]
        if c == "\\":
            if i + 1 < n:
                w.quote(s[i + 1])
                self.i = i + 2
            else:
                w.lit("\\")
                self.i = i + 1
        elif c == "'":
            j = s.find("'", i + 1, n)
            if j < 0:
                self.ctx.fail("unterminated quote")
                w.quote(s[i + 1:n])
                self.i = n
            else:
                w.quote(s[i + 1:j])
                self.i = j + 1
        elif c == '"':
            self.i = i + 1
            self._dq(w, '"')
        elif c == "$":
            self._dollar(w, False)
        elif c == "`":
            self._backtick(w)
        else:
            j = i + 1
            while j < n and s[j] not in _WORD_SPECIAL:
                j += 1
            w.lit(s[i:j])
            self.i = j

    def _dq(self, w: _Word, term: Optional[str]) -> None:
        """Double-quoted text up to ``term``; with term None, to the end of
        this lexer's region (here-doc and arithmetic bodies)."""
        s, n = self.s, self.n
        buf: List[str] = []
        start = self.i
        while self.i < n:
            c = s[self.i]
            if term is not None and c == term:
                buf.append(s[start:self.i])
                w.quote("".join(buf))
                self.i += 1
                return
            if c == "\\" and self.i + 1 < n and s[self.i + 1] in '$`"\\\n':
                buf.append(s[start:self.i])
                if s[self.i + 1] != "\n":
                    buf.append(s[self.i + 1])
                self.i += 2
                start = self.i
                continue
            if c == "$" or c == "`":
                buf.append(s[start:self.i])
                w.quote("".join(buf))
                buf = []
                if c == "$":
                    self._dollar(w, True)
                else:
                    self._backtick(w)
                start = self.i
                continue
            self.i += 1
        buf.append(s[start:self.i])
        w.quote("".join(buf))
        if term is not None:
            self.ctx.fail("unterminated quote")

    def _dollar(self, w: _Word, in_dq: bool) -> None:
        s, n, i = self.s, self.n, self.i
        nx = s[i + 1] if i + 1 < n else ""
        if nx == "(":
            if i + 2 < n and s[i + 2] == "(":
                end = self._arith_end(i)
                if end is not None:
                    scratch = _Word()
                    if self.nest < _NEST_CAP:
                        self._region(i + 3, end - 2)._dq(scratch, None)
                    w.subs.extend(scratch.subs)
                    w.assigns.extend(scratch.assigns)
                    w.expansion(s[i:end])
                    self.i = end
                    return
            self._subst(w, "$(", i)
        elif nx == "{":
            if self.nest >= _NEST_CAP:
                self.ctx.fail("nesting limit reached")
                self.i = n
                return
            self.nest += 1
            scratch = _Word()
            self.i = i + 2
            level = 1
            while self.i < n:
                c = s[self.i]
                if c == "}":
                    level -= 1
                    self.i += 1
                    if level == 0:
                        break
                elif c == "{":
                    level += 1
                    self.i += 1
                elif c == "\\":
                    self.i += 2
                elif c == "'" and not in_dq:
                    j = s.find("'", self.i + 1, n)
                    self.i = n if j < 0 else j + 1
                elif c == '"':
                    self.i += 1
                    self._dq(scratch, '"')
                elif c == "$":
                    self._dollar(scratch, True)
                elif c == "`":
                    self._backtick(scratch)
                else:
                    self.i += 1
            self.nest -= 1
            if level:
                self.ctx.fail("unterminated parameter expansion")
            self.i = min(self.i, n)
            raw = s[i:self.i]
            m = _PARAM_ASSIGN.match(raw)
            if m:
                w.assigns.append(m.group(1))
            w.subs.extend(scratch.subs)
            w.assigns.extend(scratch.assigns)
            w.expansion(raw)
        elif nx == "'" and not in_dq:
            self._ansi_c(w)
        elif nx == '"' and not in_dq:
            self.i = i + 2
            self._dq(w, '"')
        elif nx and nx in _IDENT_START:
            j = i + 2
            while j < n and s[j] in _IDENT:
                j += 1
            w.expansion(s[i:j])
            self.i = j
        elif nx and nx in "@*#?$!-0123456789":
            w.expansion(s[i:i + 2])
            self.i = i + 2
        else:
            if in_dq:
                w.quote("$")
            else:
                w.lit("$")
            self.i = i + 1

    def _arith_end(self, i: int) -> Optional[int]:
        """For ``$((`` at ``i``: the index after the closing ``))`` when the
        text is an arithmetic expansion, else None (the shell then reads it
        as a command substitution)."""
        s, n = self.s, self.n
        level = 0
        k = i + 1
        while k < n:
            c = s[k]
            if c == "(":
                level += 1
            elif c == ")":
                level -= 1
                if level == 1:
                    return k + 2 if k + 1 < n and s[k + 1] == ")" else None
            k += 1
        return None

    def _ansi_c(self, w: _Word) -> None:
        s, n = self.s, self.n
        self.i += 2
        out: List[str] = []
        cut = False

        def emit(ch: str) -> None:
            nonlocal cut
            if ch == "\x00":
                cut = True
            if not cut:
                out.append(ch)

        while self.i < n and s[self.i] != "'":
            c = s[self.i]
            if c != "\\" or self.i + 1 >= n:
                emit(c)
                self.i += 1
                continue
            e = s[self.i + 1]
            self.i += 2
            if e in _ANSI:
                emit(_ANSI[e])
            elif e in "xuU":
                width = {"x": 2, "u": 4, "U": 8}[e]
                j = self.i
                while j < n and j - self.i < width and s[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j > self.i:
                    emit(_chr(int(s[self.i:j], 16)))
                    self.i = j
                else:
                    emit("\\")
                    emit(e)
            elif e in "01234567":
                j = self.i
                while j < n and j - self.i < 2 and s[j] in "01234567":
                    j += 1
                emit(_chr(int(e + s[self.i:j], 8)))
                self.i = j
            elif e == "c" and self.i < n:
                emit(_chr(ord(s[self.i]) & 0x1F))
                self.i += 1
            else:
                emit("\\")
                emit(e)
        if self.i >= n:
            self.ctx.fail("unterminated quote")
        else:
            self.i += 1
        w.quote("".join(out))

    def _subst(self, w: _Word, kind: str, start: int) -> None:
        """``$(``, ``<(`` or ``>(`` starting at ``start``."""
        self.i = start + 2
        tokens = None
        if self.depth + 1 > self.ctx.max_depth or self.nest >= _NEST_CAP:
            self.ctx.fail("nesting deeper than max_depth")
            self.i = self._skip_balanced(self.i)
        else:
            self.depth += 1
            self.nest += 1
            try:
                tokens = self._tokens(True)
            finally:
                self.depth -= 1
                self.nest -= 1
        raw = self.s[start:self.i]
        w.subs.append(_Sub(kind, tokens, raw))
        w.expansion(raw)

    def _backtick(self, w: _Word) -> None:
        s, n = self.s, self.n
        start = self.i
        j = start + 1
        while j < n and s[j] != "`":
            j += 2 if s[j] == "\\" else 1
        if j >= n:
            self.ctx.fail("unterminated backtick")
            body = s[start + 1:n]
            self.i = n
        else:
            body = s[start + 1:j]
            self.i = j + 1
        tokens = None
        if self.depth + 1 > self.ctx.max_depth or self.nest >= _NEST_CAP:
            self.ctx.fail("nesting deeper than max_depth")
        else:
            body = _BACKTICK_UNESCAPE.sub(r"\1", body)
            tokens = _Lexer(body, self.depth + 1, self.ctx, self.nest + 1, self._span(start, self.i)).run()
        raw = s[start:self.i]
        w.subs.append(_Sub("`", tokens, raw))
        w.expansion(raw)

    def _skip_balanced(self, j: int) -> int:
        """Index just past the ``)`` closing an already-open ``(``; iterative."""
        s, n = self.s, self.n
        level = 1
        while j < n:
            c = s[j]
            if c == "\\":
                j += 2
                continue
            if c == "'":
                k = s.find("'", j + 1, n)
                j = n if k < 0 else k + 1
                continue
            if c == '"':
                j += 1
                while j < n and s[j] != '"':
                    j += 2 if s[j] == "\\" else 1
                j += 1
                continue
            if c == "(":
                level += 1
            elif c == ")":
                level -= 1
                if level == 0:
                    return j + 1
            j += 1
        self.ctx.fail("unterminated substitution")
        return n


def _chr(code: int) -> str:
    try:
        return chr(code)
    except (ValueError, OverflowError):
        return "�"


# --- structure pass ---------------------------------------------------------------


class _State:
    __slots__ = ("cwd", "stack", "home_changed", "cdpath", "env_code")

    def __init__(self, cwd: Optional[str], stack: Optional[list] = None, home_changed: bool = False,
                 cdpath: bool = False, env_code: bool = False):
        self.cwd = cwd
        self.stack = list(stack or [])
        self.home_changed = home_changed
        self.cdpath = cdpath
        self.env_code = env_code      # a shell started from here runs startup code set by a variable

    def copy(self) -> "_State":
        return _State(self.cwd, self.stack, self.home_changed, self.cdpath, self.env_code)

    def restore(self, other: "_State") -> None:
        self.cwd = other.cwd
        self.stack = list(other.stack)
        self.home_changed = other.home_changed
        self.cdpath = other.cdpath
        self.env_code = other.env_code

    def moved(self, other: "_State") -> bool:
        return self.cwd != other.cwd or self.stack != other.stack


def _base(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower()


def _assignment(w: _Word):
    v = w.value
    idx = v.find("=")
    if idx <= 0 or idx >= w.lit_prefix:
        return None
    name = v[:idx]
    if name.endswith("+"):
        name = name[:-1]
    if not name or name[0] not in _IDENT_START or any(ch not in _IDENT for ch in name):
        return None
    return name, v[idx + 1:]


def _ident(text: str) -> bool:
    return bool(text) and text[0] in _IDENT_START and all(ch in _IDENT for ch in text)


def _keyword(tok) -> Optional[str]:
    return tok.value if isinstance(tok, _Word) and not tok.special else None


def _span_of(words: List[_Word]) -> Tuple[int, int]:
    return (min(w.start for w in words), max(w.end for w in words)) if words else (0, 0)


def _wspan(w: _Word) -> Tuple[int, int]:
    return (w.start, w.end)


class _Parser:
    def __init__(self, tokens: list, depth: int, ctx: _Ctx, state: _State):
        self.t = tokens
        self.k = 0
        self.depth = depth
        self.ctx = ctx
        self.state = state

    def _peek(self, offset: int = 0):
        j = self.k + offset
        return self.t[j] if j < len(self.t) else None

    def run(self) -> _State:
        self._seq(frozenset())
        return self.state

    # lists and pipelines

    def _seq(self, terms: frozenset) -> Optional[str]:
        """Parse a list until one of ``terms`` (a reserved word or ")") at
        command position; returns the terminator found, or None at the end."""
        ctx, st = self.ctx, self.state
        chain_first, chain_plain, pending = True, True, False

        def end_chain():
            nonlocal chain_first, chain_plain, pending
            if pending:
                st.cwd = None
            chain_first, chain_plain, pending = True, True, False

        while not ctx.full:
            tok = self._peek()
            if tok is None:
                break
            if tok == "\n" or tok == ";":
                self.k += 1
                end_chain()
                continue
            if tok == ")":
                self.k += 1
                if ")" in terms:
                    end_chain()
                    return ")"
                ctx.fail("unbalanced parenthesis")
                continue
            kw = _keyword(tok)
            if kw is not None and kw in terms:
                self.k += 1
                end_chain()
                return kw
            if kw is not None and kw in _CLOSERS:
                ctx.fail("unexpected keyword")
                self.k += 1
                continue
            if tok in ("&&", "||", "|", "|&", "&", ";;"):
                if tok == ";;":
                    ctx.unmodel("case statement")
                else:
                    ctx.fail("operator without a command")
                self.k += 1
                continue
            conditional = not (chain_first or chain_plain)
            before = st.copy()
            count, plain_cd, moved_inside = self._pipeline()
            sep = self._peek()
            if sep in (";", "\n", "&", "&&", "||", ";;"):
                self.k += 1
            if sep == ";;":
                ctx.unmodel("case statement")
            if count > 1 or sep == "&":
                # A cd in a pipeline element or a background job is not
                # followed: the directory afterwards is unknown.
                moved_inside = moved_inside or st.moved(before)
                st.restore(before)
                if moved_inside:
                    st.cwd = None
            else:
                moved = st.moved(before)
                if moved and conditional:
                    pending = True
                if sep == "||" and moved:
                    st.cwd = None
            if sep == "&&":
                chain_plain = chain_plain and plain_cd
                chain_first = False
            elif sep == "||":
                chain_plain = chain_first = False
            else:
                end_chain()
        end_chain()
        return None

    def _pipeline(self):
        ctx, st = self.ctx, self.state
        ctx.pipelines += 1
        pidx = ctx.pipelines - 1
        elems = []
        start_state = st.copy()
        moved_inside = False
        while True:
            if elems:
                moved_inside = moved_inside or st.moved(start_state)
                st.restore(start_state)
            before = len(ctx.commands)
            kind, outer = self._command(pidx, len(elems))
            if kind == "simple":
                group = [outer] if outer is not None else []
            else:
                group = [c for c in ctx.commands[before:] if c.depth == self.depth]
            elems.append((group, kind))
            if self._peek() in ("|", "|&") and not ctx.full:
                self.k += 1
                while self._peek() == "\n":
                    self.k += 1
                nxt = self._peek()
                if nxt is None or (isinstance(nxt, str) and nxt != "("):
                    ctx.fail("pipe without a command")
                    break
                continue
            break
        if len(elems) > _PIPE_CAP:
            ctx.unmodel("pipeline too long")
        names: List[str] = []
        earlier: List[Simple] = []
        for idx, (group, kind) in enumerate(elems):
            prev = elems[idx - 1][0][-1].name if idx > 0 and elems[idx - 1][0] else None
            nxt_name = elems[idx + 1][0][0].name if idx + 1 < len(elems) and elems[idx + 1][0] else None
            for c in group:
                if kind == "simple":
                    c.stdin_from, c.stdout_to = prev, nxt_name
                    c.upstream = names[-_PIPE_CAP:]
                else:
                    if idx > 0:
                        c.stdin_from = c.stdin_from or prev
                        c.upstream = names[-_PIPE_CAP:] + c.upstream
                    if nxt_name is not None:
                        c.stdout_to = c.stdout_to or nxt_name
            for c in group:
                self._link_out(c, earlier)
            if idx > 0:
                for c in group:
                    if id(c) in ctx.stdin_shells and (kind == "simple" or c.stdin_from == prev):
                        self._shell_reads_pipe(c, elems, idx, earlier, kind)
            names.extend(c.name for c in group)
            earlier.extend(group)
        first_group, first_kind = elems[0]
        plain_cd = (len(elems) == 1 and first_kind == "simple" and len(first_group) == 1
                    and first_group[0].name in ("cd", "pushd"))
        return len(elems), plain_cd, moved_inside

    def _shell_reads_pipe(self, shell: Simple, elems, idx: int, earlier: List[Simple], kind: str) -> None:
        """A shell reading its script from the pipe: everything upstream is
        code. Parse it when its text is known, else mark it unknown."""
        ctx = self.ctx
        shell.reads_code_from = [c.name for c in earlier][-_PIPE_CAP:]
        for c in earlier:
            c.feeds_shell = True
        unknown = kind != "simple"
        code = None
        span = (shell.start, shell.end)
        j = idx - 1
        while not unknown and j >= 0:
            group, gkind = elems[j]
            if gkind != "simple" or not group:
                unknown = True
                break
            p = group[0]
            text = ctx.stdin_text.get(id(p), _MISSING)
            if p.name == "printf":
                # printf decodes escapes and formats: the shell's text is not the argv text.
                unknown = True
                break
            if p.name == "echo":
                args = p.argv[1:]
                opts = []
                while args and len(args[0]) > 1 and args[0][0] == "-" and set(args[0][1:]) <= set("neE"):
                    opts.append(args[0])
                    args = args[1:]
                if p.dynamic or any("e" in o for o in opts) or any("\\" in a for a in args):
                    unknown = True
                    break
                code, span = " ".join(args), (p.start, p.end)
                break
            if p.name == "cat" and all(a.startswith("-") for a in p.argv[1:]):
                if text is _MISSING:
                    j -= 1
                    continue
                if text is None:
                    unknown = True
                    break
                code, span = text
                break
            if p.name in _PASS_THROUGH and text is _MISSING:
                j -= 1
                continue
            unknown = True
            break
        if j < 0 and code is None:
            unknown = True
        if code is not None:
            self._nested_text(code, span, ctx.index_of.get(id(shell), 0), "stdin", parent_simple=shell)
        if unknown or code is None:
            shell.stdin_code_unknown = True

    def _link_out(self, holder: Simple, earlier: List[Simple]) -> None:
        """Commands in ``>(...)`` read what ``holder`` writes."""
        ctx = self.ctx
        idx = ctx.index_of.get(id(holder))
        children = [ctx.commands[j] for j in ctx.out_links.get(idx, ())]
        if not children:
            return
        feeds = False
        for child in children:
            child.upstream = holder.upstream + [holder.name] + child.upstream
            if child.position == 0:
                child.stdin_from = child.stdin_from or holder.name
                if id(child) in ctx.stdin_shells:
                    child.reads_code_from = holder.upstream + [holder.name]
                    child.stdin_code_unknown = True
                    feeds = True
            elif child.reads_code_from:
                child.reads_code_from = holder.upstream + [holder.name] + child.reads_code_from
                feeds = True
        if feeds:
            holder.feeds_shell = True
            for c in earlier:
                c.feeds_shell = True

    # commands

    def _command(self, pidx: int, position: int):
        ctx = self.ctx
        words: List[_Word] = []
        redirs: List[_RTok] = []
        prefix: List[str] = []
        t = self.t
        while self.k < len(t):
            tok = t[self.k]
            if isinstance(tok, _Word):
                kw = _keyword(tok)
                if not words and not redirs and kw is not None:
                    if kw == "!":
                        self.k += 1
                        continue
                    if kw == "time":
                        self.k += 1
                        while _keyword(self._peek()) in ("-p", "--"):
                            self.k += 1
                        prefix.append("time")
                        continue
                    if kw == "coproc":
                        self.k += 1
                        prefix.append("coproc")
                        name, after = _keyword(self._peek()), self._peek(1)
                        if name is not None and name not in _OPENERS and (after == "(" or _keyword(after) == "{"):
                            ctx.unmodel("named coproc")
                            self.k += 1
                        continue
                    if kw in _OPENERS:
                        self._compound(kw)
                        return "compound", None
                    if kw in _CLOSERS:
                        ctx.fail("unexpected keyword")
                        self.k += 1
                        continue
                words.append(tok)
                self.k += 1
                continue
            if isinstance(tok, _RTok):
                redirs.append(tok)
                self.k += 1
                continue
            if tok == "(":
                if not words and not redirs:
                    self._compound("(")
                    return "compound", None
                last = _assignment(words[-1]) if words else None
                if last is not None and last[1] == "" and words[-1].value.endswith("="):
                    ctx.unmodel("array assignment")
                    level = 0
                    while self.k < len(t):
                        if t[self.k] == "(":
                            level += 1
                        elif t[self.k] == ")":
                            level -= 1
                            if level == 0:
                                self.k += 1
                                break
                        self.k += 1
                    continue
                if len(words) == 1 and self._peek(1) == ")":
                    ctx.unmodel("function definition")
                    words, prefix = [], []
                    self.k += 2
                    while self._peek() == "\n":
                        self.k += 1
                    continue
                ctx.fail("unexpected parenthesis")
                self.k += 1
                continue
            break
        if not words and not redirs:
            return "simple", None
        return "simple", self._emit(words, redirs, pidx, position, prefix)

    def _compound(self, kw: str) -> None:
        ctx, st = self.ctx, self.state
        if ctx.nest >= _PAREN_CAP:
            ctx.fail("nesting limit reached")
            self.k = len(self.t)
            return
        ctx.nest += 1
        snapshot = st.copy()
        first = len(ctx.commands)
        try:
            if kw == "(":
                self.k += 1
                if self._seq(frozenset({")"})) != ")":
                    ctx.fail("unbalanced parenthesis")
                st.restore(snapshot)
            elif kw == "{":
                self.k += 1
                if self._seq(frozenset({"}"})) != "}":
                    ctx.fail("unterminated group")
                self._unsettle(snapshot)
            elif kw == "if":
                self.k += 1
                while True:
                    if self._seq(frozenset({"then"})) != "then":
                        ctx.fail("unterminated if")
                        break
                    found = self._seq(frozenset({"elif", "else", "fi"}))
                    if found == "elif":
                        continue
                    if (found == "else" and self._seq(frozenset({"fi"})) != "fi") or found is None:
                        ctx.fail("unterminated if")
                    break
                self._unsettle(snapshot)
            elif kw in ("while", "until"):
                self.k += 1
                if self._seq(frozenset({"do"})) != "do" or self._seq(frozenset({"done"})) != "done":
                    ctx.fail("unterminated loop")
                self._unsettle(snapshot)
            elif kw in ("for", "select"):
                if kw == "select":
                    ctx.unmodel("select loop")
                self.k += 1
                start = self.k
                found = False
                while self.k < len(self.t):
                    tok = self.t[self.k]
                    if _keyword(tok) == "do" and (self.k == start + 1 or self.t[self.k - 1] in (";", "\n")):
                        self.k += 1
                        found = True
                        break
                    if isinstance(tok, _Word):
                        if self.k == start and _ident(tok.value) and not tok.special:
                            self._var_set(tok.value, "", _wspan(tok), True)
                        self._run_subs(tok.subs)
                    self.k += 1
                if not found or self._seq(frozenset({"done"})) != "done":
                    ctx.fail("unterminated loop")
                self._unsettle(snapshot)
            elif kw == "case":
                ctx.unmodel("case statement")
                while self.k < len(self.t) and _keyword(self.t[self.k]) != "esac":
                    self.k += 1
                self.k += 1
            else:  # function
                ctx.unmodel("function definition")
                self.k += 1
                if isinstance(self._peek(), _Word):
                    self.k += 1
                if self._peek() == "(" and self._peek(1) == ")":
                    self.k += 2
                while self._peek() == "\n":
                    self.k += 1
                body = self._peek()
                if body == "(" or _keyword(body) in _OPENERS - {"function"}:
                    self._compound("(" if body == "(" else _keyword(body))
        finally:
            ctx.nest -= 1
        self._group_redirects(first)

    def _group_redirects(self, first: int) -> None:
        """Redirects written after a compound apply to every command in it."""
        ctx = self.ctx
        rts: List[_RTok] = []
        while isinstance(self._peek(), _RTok):
            rts.append(self.t[self.k])
            self.k += 1
        if not rts:
            return
        body_end = len(ctx.commands)
        body = ctx.commands[first:body_end]
        same = [c for c in body if c.depth == self.depth]
        reds = [_redirect(r) for r in rts]
        for c in body:
            c.group_redirects.extend(reds)
        for rt in rts:
            if rt.op in ("<<", "<<<"):
                ctx.unmodel("here-doc on a compound command")
            ranges = []
            if rt.target is not None:
                ranges += self._run_subs(rt.target.subs)
            ranges += self._run_subs(rt.body_subs)
            stdin_shells = [c for c in same if id(c) in ctx.stdin_shells]
            if rt.op == "<" and not ranges:
                for c in stdin_shells:
                    c.stdin_code_unknown = True
                    c.runs_code.append("script_file")
            for kind, a, b in ranges:
                children = [c for c in ctx.commands[a:b] if c.depth == self.depth + 1 and c.parent is None]
                if not children:
                    continue
                if not same:
                    ctx.unmodel("process substitution on an empty compound")
                    continue
                holder_idx = ctx.index_of.get(id(same[0]))
                child_names = [c.name for c in children]
                for c in children:
                    c.parent, c.via = holder_idx, kind
                if kind == "<(" and rt.op == "<":
                    for c in children:
                        c.stdout_to = c.stdout_to or same[0].name
                    for c in same:
                        c.stdin_from = c.stdin_from or children[-1].name
                        c.upstream = child_names + c.upstream
                        c.inputs.extend(child_names)
                    for c in stdin_shells:
                        c.reads_code_from.extend(child_names)
                        c.stdin_code_unknown = True
                    if stdin_shells:
                        for c in children:
                            c.feeds_shell = True
                elif kind == ">(":
                    body_names = [c.name for c in same]
                    for c in children:
                        c.upstream = body_names + c.upstream
                        if c.position == 0:
                            c.stdin_from = c.stdin_from or same[-1].name
                            if id(c) in ctx.stdin_shells:
                                c.reads_code_from = list(body_names)
                                c.stdin_code_unknown = True
                                for b_ in same:
                                    b_.feeds_shell = True
                else:
                    ctx.unmodel("process substitution in a compound redirect")

    def _unsettle(self, snapshot: _State) -> None:
        """A compound never carries a changed cwd out: it becomes unknown."""
        if self.state.moved(snapshot):
            self.state.cwd = None

    # nested code

    def _run_subs(self, subs: List[_Sub]) -> list:
        ranges = []
        for sub in subs:
            if self.ctx.full:
                break
            if sub.tokens is not None:
                a = len(self.ctx.commands)
                _Parser(sub.tokens, self.depth + 1, self.ctx, self.state.copy()).run()
                ranges.append((sub.kind, a, len(self.ctx.commands)))
        return ranges

    def _adopt(self, ranges: list, idx: int, holder: Simple, code_reader: bool) -> None:
        ctx = self.ctx
        for kind, a, b in ranges:
            children = [c for c in ctx.commands[a:b] if c.parent is None and c.depth == self.depth + 1]
            for c in children:
                c.parent, c.via = idx, kind
            if kind == "<(":
                for c in children:
                    holder.inputs.append(c.name)
                    if c.stdout_to is None:
                        c.stdout_to = holder.name
                    if code_reader:
                        c.feeds_shell = True
                        holder.reads_code_from.append(c.name)
                if code_reader and children:
                    holder.stdin_code_unknown = True
            elif kind == ">(":
                ctx.out_links.setdefault(idx, []).extend(ctx.index_of[id(c)] for c in children)

    def _mark(self, a: int, parent: int, via: str, remote: bool, dynamic: bool) -> None:
        for c in self.ctx.commands[a:]:
            if remote:
                c.remote = True
            if c.parent is None and c.depth == self.depth + 1:
                c.parent, c.via = parent, via
                if dynamic:
                    c.dynamic = True

    def _nested_text(self, text: str, span: Tuple[int, int], parent: int, via: str, *, shared: bool = False,
                     remote: bool = False, dynamic: bool = False, parent_simple: Optional[Simple] = None) -> None:
        ctx = self.ctx
        if ctx.full:
            return
        depth = self.depth if parent_simple is None else parent_simple.depth
        if depth + 1 > ctx.max_depth:
            ctx.fail("nesting deeper than max_depth")
            return
        if len(text) > ctx.budget:
            ctx.unmodel("nested text over the work limit")
            return
        ctx.budget -= len(text)
        a = len(ctx.commands)
        state = self.state if shared else self.state.copy()
        if parent_simple is not None and parent_simple.home_changed:
            state.home_changed = True
        tokens = _Lexer(text, depth + 1, ctx, base=span).run()
        _Parser(tokens, depth + 1, ctx, state).run()
        saved, self.depth = self.depth, depth
        try:
            self._mark(a, parent, via, remote, dynamic)
        finally:
            self.depth = saved

    def _nested_words(self, words: List[_Word], parent: int, via: str, *, remote: bool = False,
                      dynamic: bool = False) -> None:
        ctx = self.ctx
        if ctx.full or not words:
            return
        if self.depth + 1 > ctx.max_depth:
            ctx.fail("nesting deeper than max_depth")
            return
        a = len(ctx.commands)
        _Parser([w.plain() for w in words], self.depth + 1, ctx, self.state.copy()).run()
        self._mark(a, parent, via, remote, dynamic)

    # emission

    def _emit(self, words: List[_Word], redirs: List[_RTok], pidx: int, position: int,
              prefix: List[str]) -> Optional[Simple]:
        ctx, st = self.ctx, self.state
        seen = list(words)
        env: Dict[str, str] = {}
        lead = []
        i = 0
        while i < len(words):
            pair = _assignment(words[i])
            if pair is None:
                break
            env[pair[0]] = pair[1]
            lead.append((pair[0], pair[1], words[i]))
            i += 1
        standalone = i == len(words) and not prefix
        rest, wrappers, cwd_override, xargs, post_text, made, wrapped_assign, unset = self._unwrap(words[i:], env)
        seen.extend(made)
        wrappers = prefix + wrappers
        argv = [w.value for w in rest]
        name = _base(argv[0]) if argv else ""

        for n_, v_, w_ in lead:
            self._var_set(n_, v_, _wspan(w_), standalone)
        for n_, v_, w_ in wrapped_assign:
            self._var_set(n_, v_, _wspan(w_), False)
        for n_ in unset:
            self._var_set(n_, "", _span_of(rest or words), False)
        for w in seen + [r.target for r in redirs if r.target is not None]:
            for n_ in w.assigns:
                self._var_set(n_, "", _wspan(w), True)

        shell_mode, script = self._shell_mode(name, rest)
        own_stdin = any(r.op in _STDIN_OPS for r in redirs)
        code_reader = shell_mode == "file" or name in ("source", ".")

        ranges = []
        for w in seen:
            ranges += self._run_subs(w.subs)
        for r in redirs:
            if r.target is not None:
                ranges += self._run_subs(r.target.subs)
            ranges += self._run_subs(r.body_subs)

        if not rest and not redirs:
            if any(kind in ("<(", ">(") for kind, _a, _b in ranges):
                ctx.unmodel("process substitution without a command")
            return None

        subst: List[str] = []
        for w in seen + [r.target for r in redirs if r.target is not None]:
            for sub in w.subs:
                if sub.kind not in subst:
                    subst.append(sub.kind)
        starts = [w.start for w in words] + [r.start for r in redirs]
        ends = [w.end for w in words] + [r.end for r in redirs]
        simple = Simple(
            argv=argv,
            name=name,
            wrappers=wrappers,
            depth=self.depth,
            pipeline=pidx,
            position=position,
            cwd=cwd_override if cwd_override is not None else st.cwd,
            redirects=[_redirect(r) for r in redirs],
            env=env,
            dynamic=xargs or any(w.dynamic for w in rest) or bool(rest and rest[0].glob),
            name_dynamic=bool(rest) and (rest[0].dynamic or rest[0].glob),
            subst=subst,
            home_changed=st.home_changed,
            start=min(starts),
            end=max(ends),
            source=ctx.source,
        )
        if xargs:
            simple.runs_code.append("xargs")
        if rest and rest[0].lit_prefix and argv[0].startswith("="):
            # zsh expands "=name" to a path looked up at run time.
            simple.name_dynamic = simple.dynamic = True
        if name in _SHELLS and st.env_code:
            simple.runs_code.append("env_code")
        if any(t.startswith(("/dev/tcp/", "/dev/udp/")) for t in argv[1:] + [r.target for r in simple.redirects]):
            simple.net_redirect = True
            if name == "exec":
                ctx.net_fd_opened = True
        if not ctx.add(simple):
            return None
        idx = len(ctx.commands) - 1
        self._adopt(ranges, idx, simple, code_reader)
        for r in redirs:
            if r.op == "<<":
                ctx.stdin_text[id(simple)] = (r.processed or "", r.body_span)
            elif r.op == "<<<" and r.target is not None:
                ctx.stdin_text[id(simple)] = (r.target.value, _wspan(r.target))
            elif r.op in ("<", "<&", "<>"):
                ctx.stdin_text[id(simple)] = None

        if name in ("cd", "pushd", "popd") and not simple.name_dynamic:
            self._cd(name, rest[1:], env)
        self._builtin_vars(name, rest)

        if post_text is not None:
            self._nested_text(post_text, _span_of(rest[1:]), idx, "watch")
        if shell_mode == "c":
            if script is not None:
                self._nested_text(script.value, _wspan(script), idx, "-c")
        elif shell_mode == "stdin":
            if own_stdin:
                for r in redirs:
                    if r.op == "<<" and r.processed:
                        self._nested_text(r.processed, r.body_span, idx, "<<")
                    elif r.op == "<<<" and r.target is not None:
                        self._nested_text(r.target.value, _wspan(r.target), idx, "<<<")
                    elif r.op in ("<", "<&", "<>"):
                        simple.runs_code.append("script_file")
                        simple.stdin_code_unknown = True
            else:
                ctx.stdin_shells.add(id(simple))
        elif shell_mode == "file":
            simple.runs_code.append("script_file")
        else:
            self._argument_code(simple, rest, idx)
        if rest and "/" in argv[0] and not simple.name_dynamic and shell_mode is None:
            directory = argv[0].rsplit("/", 1)[0]
            if directory not in _SYSTEM_DIRS and "script_file" not in simple.runs_code:
                simple.runs_code.append("script_file")
        return simple

    def _argument_code(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        """Commands that run one of their arguments, or another file, as code."""
        ctx = self.ctx
        name = simple.name
        argv = [w.value for w in rest]
        reasons = simple.runs_code

        def nest(text, span, via="-c"):
            self._nested_text(text, span, idx, via)

        if name == "eval":
            if any(w.dynamic for w in rest[1:]):
                ctx.unmodel("eval with dynamic argument")
            if len(rest) > 1:
                before = self.state.copy()
                self._nested_text(" ".join(argv[1:]), _span_of(rest[1:]), idx, "eval", shared=True)
                if self.state.moved(before):
                    self.state.cwd = None
        elif name in ("source", "."):
            if any(w.dynamic for w in rest[1:2]):
                ctx.unmodel("source with dynamic argument")
            if len(rest) > 1:
                reasons.append("script_file")
        elif name == "alias":
            if any("=" in a for a in argv[1:]):
                ctx.unmodel("alias definition")
        elif name == "hash":
            if any(a.startswith("-") and not a.startswith("--") and "p" in a for a in argv[1:]):
                ctx.unmodel("command lookup changed (hash -p)")
        elif name == "enable":
            if any(a.startswith("-") and not a.startswith("--") and "f" in a for a in argv[1:]):
                reasons.append("loads_library")
        elif name == "trap":
            args = rest[1:]
            if args and args[0].value == "--":
                args = args[1:]
            if len(args) >= 2 and not args[0].value.startswith("-"):
                self._nested_text(args[0].value, _wspan(args[0]), idx, "trap")
        elif name in ("find", "gfind"):
            j = 1
            while j < len(rest):
                if argv[j] in ("-exec", "-execdir", "-ok", "-okdir"):
                    if "find_exec" not in reasons:
                        reasons.append("find_exec")
                    seg = []
                    j += 1
                    while j < len(rest) and argv[j] not in (";", "+"):
                        seg.append(rest[j])
                        j += 1
                    self._nested_words(seg, idx, "exec", dynamic=True)
                elif argv[j] == "-delete" and "find_delete" not in reasons:
                    reasons.append("find_delete")
                j += 1
        elif name == "parallel":
            self._parallel(rest, idx)
        elif name == "ssh":
            self._ssh(simple, rest, idx)
        elif name in ("docker", "podman", "nerdctl"):
            self._container(simple, rest, idx)
        elif name == "kubectl":
            self._kubectl(rest, idx)
        elif name == "git":
            self._git(simple, rest, idx)
        elif name.startswith("python") or name in ("pypy", "pypy3"):
            self._interpreter(simple, argv, inline=("-c",), module=("-m",), cluster="c")
        elif name in ("node", "nodejs"):
            self._interpreter(simple, argv, inline=("-e", "--eval", "-p", "--print"), module=("-r", "--require"))
        elif name == "perl":
            self._interpreter(simple, argv, inline=("-e", "-E"), cluster="eE")
        elif name in ("ruby", "lua", "luajit", "rscript", "swift"):
            self._interpreter(simple, argv, inline=("-e",))
        elif name == "php":
            self._interpreter(simple, argv, inline=("-r",))
        elif name in ("tclsh", "wish"):
            self._interpreter(simple, argv)
        elif name == "expect":
            self._interpreter(simple, argv, inline=("-c",))
        elif name == "osascript":
            self._interpreter(simple, argv, inline=("-e",))
        elif name == "deno":
            if len(argv) > 1 and argv[1] == "eval":
                reasons.append("inline_code")
            elif len(argv) > 1 and argv[1] == "run":
                reasons.append("script_file")
            elif len(argv) > 1 and argv[1] == "task":
                reasons.append("package_script")
        elif name in ("pwsh", "powershell"):
            low = [a.lower() for a in argv[1:]]
            if any(a.lstrip("-/") in ("c", "command", "encodedcommand", "ec", "e", "enc") for a in low):
                reasons.append("inline_code")
            elif any(a.lstrip("-/") in ("f", "file") for a in low):
                reasons.append("script_file")
        elif name in ("awk", "gawk", "mawk", "nawk"):
            self._awk(simple, argv)
        elif name in ("sed", "gsed"):
            self._sed(simple, argv)
        elif name == "rsync":
            self._value_options(simple, rest, idx, "rsync_shell", short="e", long=("rsh", "rsync-path"))
        elif name in ("tar", "bsdtar", "gtar"):
            self._tar(simple, rest, idx)
        elif name in ("nc", "ncat", "netcat"):
            self._value_options(simple, rest, idx, "nc_exec", short="ec",
                                long=("sh-exec", "exec", "lua-exec"))
        elif name == "socat":
            for w in rest[1:]:
                head, _sep, tail = w.value.partition(":")
                if head.upper() in ("EXEC", "SYSTEM"):
                    if "socat_exec" not in reasons:
                        reasons.append("socat_exec")
                    nest(tail.split(",", 1)[0], _wspan(w), "socat")
        elif name == "tmux":
            sub = next((a for a in argv[1:] if not a.startswith("-")), None)
            if sub in _TMUX_RUN:
                reasons.append("terminal_mux")
                after = argv.index(sub) + 1
                for w in rest[after:]:
                    if not w.value.startswith("-") and any(ch in _META for ch in w.value):
                        nest(w.value, _wspan(w), "tmux")
        elif name == "screen":
            if any(not a.startswith("-") for a in argv[1:]):
                reasons.append("terminal_mux")
        elif name in _VIM:
            self._vim(simple, rest, idx)
        elif name in _BUILD_TOOLS:
            reasons.append("build_tool")
        elif name == "go" and len(argv) > 1 and argv[1] in ("run", "test", "generate"):
            reasons.append("build_tool")
        elif name == "cargo" and len(argv) > 1 and argv[1] in ("run", "test", "bench", "build", "b", "r", "t"):
            reasons.append("build_tool")
        elif name in ("npx", "bunx", "pnpx", "uvx"):
            reasons.append("package_script")
        elif name == "bun" and len(argv) > 1 and argv[1] in ("-e", "--eval", "eval"):
            reasons.append("inline_code")
        elif name in ("yarn", "pnpm") and len(argv) > 1 and not argv[1].startswith("-") \
                and argv[1] not in _YARN_PNPM_BUILTINS:
            # "yarn <script>", "pnpm <script>", "pnpm dlx", "yarn create" run package code.
            reasons.append("package_script")
        elif name in _PACKAGE_RUN and len(argv) > 1 and argv[1] in _PACKAGE_RUN[name]:
            reasons.append("package_script")
        if name not in _NOT_SHELL_C and not name.startswith("python") and name not in (
                "eval", "trap", "find", "gfind", "parallel", "su") or name == "su":
            self._dash_c(simple, rest, idx)

    def _dash_c(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        argv = [w.value for w in rest]
        found = False
        for j in range(1, len(rest)):
            v = argv[j]
            text = span = None
            if v in ("-c", "--command") and j + 1 < len(rest):
                text, span = argv[j + 1], _wspan(rest[j + 1])
            elif v.startswith("--command="):
                text, span = v.split("=", 1)[1], _wspan(rest[j])
            elif simple.name == "script" and v.startswith("-") and not v.startswith("--") and v.endswith("c") \
                    and j + 1 < len(rest):
                text, span = argv[j + 1], _wspan(rest[j + 1])
            if text is not None:
                found = True
                self._nested_text(text, span, idx, "-c")
        if found:
            self.ctx.note("argument after -c parsed as shell")
            simple.runs_code.append("dash_c")

    def _interpreter(self, simple: Simple, argv: List[str], inline=(), module=(), cluster="") -> None:
        reasons = simple.runs_code
        for a in argv[1:]:
            if a in inline or (cluster and a.startswith("-") and not a.startswith("--")
                               and any(ch in cluster for ch in a[1:]) and a not in module):
                reasons.append("inline_code")
                return
            if a in module or any(a.startswith(m) and len(m) == 2 and len(a) > 2 for m in module):
                reasons.append("module")
                return
            if a == "--":
                continue
            if not a.startswith("-"):
                reasons.append("script_file")
                return
        reasons.append("stdin_code")

    def _awk(self, simple: Simple, argv: List[str]) -> None:
        j = 1
        while j < len(argv) and argv[j].startswith("-") and argv[j] != "--":
            if argv[j] in ("-f", "--file") or argv[j].startswith("-f"):
                simple.runs_code.append("script_file")
                return
            j += 2 if argv[j] in ("-F", "-v") else 1
        if argv[j:j + 1] == ["--"]:
            j += 1
        if j < len(argv) and (len(argv[j]) > 4096 or _AWK_CODE.search(argv[j])):
            simple.runs_code.append("inline_code")

    def _sed(self, simple: Simple, argv: List[str]) -> None:
        scripts = []
        j = 1
        explicit = False
        while j < len(argv):
            a = argv[j]
            if a in ("-e", "--expression") and j + 1 < len(argv):
                scripts.append(argv[j + 1])
                explicit = True
                j += 2
                continue
            if a.startswith("--expression="):
                scripts.append(a.split("=", 1)[1])
                explicit = True
            elif a in ("-f", "--file") or a.startswith("--file="):
                simple.runs_code.append("script_file")
                return
            elif not a.startswith("-") and not explicit:
                scripts.append(a)
                break
            j += 1
        for sc in scripts:
            if len(sc) > 4096 or _SED_CODE.search(sc):
                simple.runs_code.append("inline_code")
                return

    def _value_options(self, simple: Simple, rest: List[_Word], idx: int, reason: str, short: str,
                       long: tuple) -> None:
        argv = [w.value for w in rest]
        for j in range(1, len(rest)):
            a = argv[j]
            text = span = None
            if a.startswith("--"):
                key, eq, val = a[2:].partition("=")
                if key in long:
                    if eq:
                        text, span = val, _wspan(rest[j])
                    elif j + 1 < len(rest):
                        text, span = argv[j + 1], _wspan(rest[j + 1])
            elif a.startswith("-") and len(a) > 1:
                for p, ch in enumerate(a[1:]):
                    if ch in short:
                        tail = a[p + 2:]
                        if tail:
                            text, span = tail, _wspan(rest[j])
                        elif j + 1 < len(rest):
                            text, span = argv[j + 1], _wspan(rest[j + 1])
                        break
            if text is not None:
                if reason not in simple.runs_code:
                    simple.runs_code.append(reason)
                self._nested_text(text, span, idx, simple.name)

    def _tar(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        argv = [w.value for w in rest]
        for j in range(1, len(rest)):
            a = argv[j]
            text = span = None
            key, eq, val = a[2:].partition("=") if a.startswith("--") else ("", "", "")
            if key in ("to-command", "use-compress-program", "rsh-command", "info-script", "new-volume-script"):
                if eq:
                    text, span = val, _wspan(rest[j])
                elif j + 1 < len(rest):
                    text, span = argv[j + 1], _wspan(rest[j + 1])
            elif key == "checkpoint-action":
                if "exec" in val:
                    text, span = val.split("exec=", 1)[-1], _wspan(rest[j])
            elif a in ("-I", "-F") and j + 1 < len(rest):
                text, span = argv[j + 1], _wspan(rest[j + 1])
            if text is not None:
                if "tar_command" not in simple.runs_code:
                    simple.runs_code.append("tar_command")
                self._nested_text(text, span, idx, "tar")

    def _vim(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        argv = [w.value for w in rest]
        for j in range(1, len(rest)):
            a = argv[j]
            cmd = span = None
            if a in ("-c", "--cmd", "-S") and j + 1 < len(rest):
                cmd, span = argv[j + 1], _wspan(rest[j + 1])
            elif a.startswith("+"):
                cmd, span = a[1:], _wspan(rest[j])
            if cmd is not None:
                if "editor_command" not in simple.runs_code:
                    simple.runs_code.append("editor_command")
                if "!" in cmd:
                    self._nested_text(cmd.split("!", 1)[1], span, idx, "vim")

    def _git(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        argv = [w.value for w in rest]
        reasons = simple.runs_code
        j = 1
        while j < len(rest):
            a = argv[j]
            if a == "-c" and j + 1 < len(rest):
                key, _eq, val = argv[j + 1].partition("=")
                key = key.lower()
                code = (key in _GIT_CODE_KEYS or key.startswith("filter.") or key.endswith(".textconv")
                        or (key.startswith("alias.") and val.startswith("!")))
                if code:
                    if "git_command_config" not in reasons:
                        reasons.append("git_command_config")
                    if key.startswith("alias."):
                        self._nested_text(val[1:], _wspan(rest[j + 1]), idx, "git")
                    elif key in _GIT_SHELL_KEYS:
                        self._nested_text(val, _wspan(rest[j + 1]), idx, "git")
                j += 2
                continue
            for opt in ("--upload-pack", "--receive-pack", "--exec"):
                if a == opt or a.startswith(opt + "="):
                    if "git_command_config" not in reasons:
                        reasons.append("git_command_config")
                    if a.startswith(opt + "="):
                        self._nested_text(a.split("=", 1)[1], _wspan(rest[j]), idx, "git")
                    elif j + 1 < len(rest):
                        self._nested_text(argv[j + 1], _wspan(rest[j + 1]), idx, "git")
            j += 1

    def _parallel(self, rest: List[_Word], idx: int) -> None:
        argv = [w.value for w in rest]
        j = 1
        while j < len(rest) and argv[j].startswith("-") and not argv[j].startswith(":::"):
            v = argv[j]
            if v.startswith("--"):
                j += 1
            elif len(v) == 2 and v[1] in _PARALLEL_ARG:
                j += 2
            else:
                j += 1
        cmd = []
        while j < len(rest) and argv[j] not in (":::", "::::", ":::+", "::::+"):
            cmd.append(rest[j])
            j += 1
        if len(cmd) == 1 and any(ch in _META for ch in cmd[0].value):
            self._nested_text(cmd[0].value, _wspan(cmd[0]), idx, "parallel", dynamic=True)
        else:
            self._nested_words(cmd, idx, "parallel", dynamic=True)

    def _ssh(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        ctx = self.ctx
        argv = [w.value for w in rest]
        j = 1
        while j < len(rest):
            v = argv[j]
            if v == "--":
                j += 1
                break
            if not (v.startswith("-") and len(v) > 1):
                break
            consumed = False
            for p, ch in enumerate(v[1:]):
                if ch in _SSH_ARG:
                    value = v[p + 2:]
                    if not value:
                        value = argv[j + 1] if j + 1 < len(argv) else ""
                        consumed = True
                    if ch == "o":
                        self._ssh_option(simple, value, _wspan(rest[j + 1] if consumed and j + 1 < len(rest)
                                                               else rest[j]), idx)
                    break
                if ch not in _SSH_FLAG:
                    ctx.unmodel(f"ssh option -{ch}")
                    break
            j += 2 if consumed else 1
        j += 1
        if j < len(rest):
            ctx.note("remote command parsed")
            self._nested_text(" ".join(argv[j:]), _span_of(rest[j:]), idx, "ssh", remote=True)

    def _ssh_option(self, simple: Simple, value: str, span: Tuple[int, int], idx: int) -> None:
        key, val = value, ""
        for k, ch in enumerate(value):
            if ch in "= \t":
                key, val = value[:k], value[k + 1:].lstrip("= \t")
                break
        if key.lower() in _SSH_CODE_KEYS:
            if "ssh_command_option" not in simple.runs_code:
                simple.runs_code.append("ssh_command_option")
            self._nested_text(val, span, idx, "ssh")

    def _container(self, simple: Simple, rest: List[_Word], idx: int) -> None:
        ctx = self.ctx
        name = simple.name
        argv = [w.value for w in rest]
        j = 1
        while j < len(rest) and argv[j].startswith("-"):
            key = argv[j].split("=", 1)[0]
            if key in _CONTAINER_GLOBAL_FLAG or ("=" in argv[j] and key in _CONTAINER_GLOBAL_ARG):
                j += 1
            elif key in _CONTAINER_GLOBAL_ARG:
                j += 2
            else:
                ctx.unmodel(f"{name} option {key}")
                j += 1
        if j < len(rest) and argv[j] in ("container", "image", "buildx"):
            j += 1
        if j < len(rest) and argv[j] == "build":
            simple.runs_code.append("build_tool")
            return
        if j >= len(rest) or argv[j] not in ("run", "exec"):
            return
        j += 1
        while j < len(rest) and argv[j].startswith("-"):
            v = argv[j]
            if v == "--":
                j += 1
                break
            key = v.split("=", 1)[0]
            short_flags = not v.startswith("--") and len(v) > 1 and all(ch in "ditPq" for ch in v[1:])
            if key == "--health-cmd":
                simple.runs_code.append("container_health_cmd")
            if key in _CONTAINER_FLAG or short_flags:
                j += 1
            elif key in _CONTAINER_ARG:
                j += 1 if "=" in v else 2
            elif not v.startswith("--") and v[:2] in _CONTAINER_ARG:
                j += 1
            else:
                ctx.unmodel(f"{name} option {key}")
                j += 1
        j += 1
        if j < len(rest):
            ctx.note("container command parsed")
            self._nested_words(rest[j:], idx, name, remote=True)

    def _kubectl(self, rest: List[_Word], idx: int) -> None:
        ctx = self.ctx
        argv = [w.value for w in rest]
        j = 1
        while j < len(rest) and argv[j].startswith("-"):
            key = argv[j].split("=", 1)[0]
            j += 1 if "=" in argv[j] else (2 if key in _KUBECTL_GLOBAL_ARG else 1)
        if j >= len(rest) or argv[j] != "exec":
            return
        j += 1
        pod_seen = False
        while j < len(rest):
            v = argv[j]
            if v == "--":
                j += 1
                break
            if v.startswith("-"):
                key = v.split("=", 1)[0]
                short_flags = not v.startswith("--") and len(v) > 1 and all(ch in "itq" for ch in v[1:])
                if key in _KUBECTL_EXEC_FLAG or short_flags:
                    j += 1
                elif key in _KUBECTL_EXEC_ARG:
                    j += 1 if "=" in v else 2
                else:
                    ctx.unmodel(f"kubectl option {key}")
                    j += 1
                continue
            if pod_seen:
                break
            pod_seen = True
            j += 1
        if j < len(rest):
            ctx.note("container command parsed")
            self._nested_words(rest[j:], idx, "kubectl", remote=True)

    def _shell_mode(self, name: str, rest: List[_Word]):
        """For a shell: ("c", script word), ("file", None) or ("stdin", None)."""
        if name not in _SHELLS:
            return None, None
        argv = [w.value for w in rest]
        i, cflag, sflag = 1, False, False
        while i < len(argv):
            a = argv[i]
            if a in ("--", "-"):
                i += 1
                break
            if a.startswith("--"):
                i += 2 if a in ("--rcfile", "--init-file") else 1
                continue
            if len(a) > 1 and a[0] in "-+":
                letters = a[1:]
                if a[0] == "-" and "c" in letters:
                    cflag = True
                if a[0] == "-" and "s" in letters:
                    sflag = True
                i += 2 if ("o" in letters or "O" in letters) else 1
                continue
            break
        if cflag:
            return "c", rest[i] if i < len(rest) else None
        if i < len(argv) and not sflag:
            return "file", None
        return "stdin", None

    def _unwrap(self, words: List[_Word], env: Dict[str, str]):
        wrappers: List[str] = []
        cwd_override = None
        xargs = False
        post_text = None
        made: List[_Word] = []
        assigned: list = []
        unset: List[str] = []
        for _ in range(_WRAP_CAP):
            if not words:
                break
            head = words[0]
            if head.dynamic or head.glob:
                break
            nm = _base(head.value)
            spec = _WRAPPERS.get(nm)
            if spec is None:
                break
            if spec.sub:
                if len(words) < 2 or words[1].value != spec.sub:
                    break
                j, opts, unknown = _skip_options(words[1:], spec, None, assigned)
                j += 1
            else:
                if spec.shell_c and any(w.value in ("-c", "--command") or w.value.startswith("--command=")
                                        for w in words[1:]):
                    break
                j, opts, unknown = _skip_options(words, spec, env if spec.assign else None, assigned)
            for opt in unknown:
                self.ctx.unmodel(f"unknown option {opt} for {nm}")
            if nm == "command" and ("v" in opts or "V" in opts):
                break
            if nm == "env":
                for key in ("u", "unset"):
                    if key in opts:
                        unset.append(opts[key])
            if nm == "env" and ("S" in opts or "split-string" in opts):
                text = opts.get("S") or opts.get("split-string") or ""
                split = [tok for tok in _Lexer(text, self.depth, self.ctx, base=_span_of(words)).run()
                         if isinstance(tok, _Word)]
                made.extend(split)
                words = split + words[j:]
                wrappers.append(nm)
                continue
            if nm == "watch" and "x" not in opts and "exec" not in opts and j < len(words) \
                    and any(ch in _META for w in words[j:] for ch in w.value):
                post_text = " ".join(w.value for w in words[j:])
                break
            if j >= len(words):
                break
            if nm == "env" and ("C" in opts or "chdir" in opts):
                cwd_override = self._dir_text(opts.get("C") or opts.get("chdir") or "")
            if nm == "sudo" and ("D" in opts or "chdir" in opts):
                cwd_override = self._dir_text(opts.get("D") or opts.get("chdir") or "")
            if nm == "xargs":
                xargs = True
            wrappers.append(nm)
            words = words[j:]
        else:
            if words and not words[0].dynamic and _base(words[0].value) in _WRAPPERS:
                self.ctx.unmodel("wrapper limit reached")
        return words, wrappers, cwd_override, xargs, post_text, made, assigned, unset

    # variables and working directory

    def _var_set(self, name: str, value: str, span: Tuple[int, int], standalone: bool) -> None:
        self.ctx.assign(name, value, standalone, self.depth, span)
        st = self.state
        if name == "HOME":
            st.home_changed = True
            st.cwd = None
        elif name in ("PWD", "OLDPWD", "CDPATH"):
            st.cwd = None
            if name == "CDPATH":
                st.cdpath = True
        if name in _ENV_CODE_VARS or name.startswith(("LD_", "DYLD_")):
            st.env_code = True

    def _builtin_vars(self, name: str, rest: List[_Word]) -> None:
        """Builtins that set variables named in their arguments."""
        args = rest[1:]
        if name in _DECLARERS:
            for w in args:
                pair = _assignment(w)
                if pair is not None:
                    self._var_set(pair[0], pair[1], _wspan(w), True)
        elif name == "unset":
            if not any(w.value == "-f" for w in args):
                for w in args:
                    if _ident(w.value):
                        self._var_set(w.value, "", _wspan(w), True)
        elif name == "read":
            j = 0
            while j < len(args) and args[j].value.startswith("-"):
                v = args[j].value
                if v[-1:] in "adinNptu" and len(v) == 2:
                    if v == "-a" and j + 1 < len(args):
                        self._var_set(args[j + 1].value, "", _wspan(args[j + 1]), True)
                    j += 2
                else:
                    j += 1
            for w in args[j:]:
                if _ident(w.value):
                    self._var_set(w.value, "", _wspan(w), True)
        elif name == "printf":
            for j, w in enumerate(args[:-1]):
                if w.value == "-v":
                    self._var_set(args[j + 1].value, "", _wspan(args[j + 1]), True)
        elif name in ("mapfile", "readarray"):
            names_ = [w for w in args if _ident(w.value)]
            if names_:
                self._var_set(names_[-1].value, "", _wspan(names_[-1]), True)
        elif name == "getopts" and len(args) >= 2 and _ident(args[1].value):
            self._var_set(args[1].value, "", _wspan(args[1]), True)

    def _dir_text(self, text: str) -> Optional[str]:
        """A cd target is followed only when it is a literal absolute or
        home path."""
        st = self.state
        if not text or (st.home_changed and _home_form(text)):
            return None
        p = _expand_home(text, self.ctx.home)
        if "$" in p or _tilde_user(p) or not _rooted(p):
            return None
        return _norm(p)

    def _cd(self, name: str, args: List[_Word], env: Dict[str, str]) -> None:
        st = self.state
        if any(k in env for k in ("HOME", "CDPATH", "PWD", "OLDPWD")):
            st.cwd = None
            return
        while args and args[0].value.startswith("-") and len(args[0].value) > 1 and name == "cd":
            done = args[0].value == "--"
            args = args[1:]
            if done:
                break
        if name == "cd":
            if not args:
                st.cwd = None if st.home_changed else self.ctx.home
            elif args[0].value == "-":
                st.cwd = None
            else:
                st.cwd = self._target_dir(args[0])
        elif name == "pushd":
            if not args or args[0].value[:1] in ("+", "-"):
                st.cwd = None
                return
            st.stack.append(st.cwd)
            st.cwd = self._target_dir(args[0])
        else:
            if args or not st.stack:
                st.cwd = None
            else:
                st.cwd = st.stack.pop()

    def _target_dir(self, w: _Word) -> Optional[str]:
        if w.subs or w.glob:
            return None
        return self._dir_text(w.value)


_MISSING = object()


def _skip_options(words: List[_Word], spec: _Wrap, env: Optional[Dict[str, str]], assigned: list):
    """Index of the wrapped command in ``words`` (words[0] is the wrapper),
    the options seen as {letter or long name: argument or ""}, and options
    not in the wrapper's table."""
    opts: Dict[str, str] = {}
    unknown: List[str] = []
    n = len(words)
    i = 1
    while i < n:
        v = words[i].value
        if v == "--":
            i += 1
            break
        if v == "-" and spec.dash:
            i += 1
            continue
        if v.startswith("--") and len(v) > 2:
            key, eq, val = v[2:].partition("=")
            if not eq and key in spec.long_arg:
                val = words[i + 1].value if i + 1 < n else ""
                i += 1
            elif key not in spec.long_arg and key not in spec.long_flags and not spec.long_any:
                unknown.append("--" + key)
            opts[key] = val
            i += 1
            continue
        if v.startswith("-") and len(v) > 1:
            consumed = False
            cluster = v[1:]
            for p, ch in enumerate(cluster):
                if ch in spec.short_arg:
                    arg = cluster[p + 1:]
                    if not arg:
                        arg = words[i + 1].value if i + 1 < n else ""
                        consumed = True
                    opts[ch] = arg
                    break
                if ch in spec.opt_attached:
                    opts[ch] = cluster[p + 1:]
                    break
                if not spec.any_short and ch not in spec.flags:
                    unknown.append("-" + ch)
                opts[ch] = ""
            i += 2 if consumed else 1
            continue
        break
    if spec.positionals:
        i += spec.positionals
    if env is not None:
        while i < n:
            pair = _assignment(words[i])
            if pair is None:
                break
            env[pair[0]] = pair[1]
            assigned.append((pair[0], pair[1], words[i]))
            i += 1
    return i, opts, unknown


def _redirect(rt: _RTok) -> Redirect:
    op, fd = rt.op, rt.fd
    target = rt.target.value if rt.target is not None else ""
    if op == ">":
        op = ">" if fd in (None, 1) else f"{fd}>"
    elif op == ">>":
        op = ">>" if fd in (None, 1) else f"{fd}>>"
    elif op == ">&":
        if not (_ascii_int(target) or target == "-"):
            op = "&>" if fd is None else f"{fd}>"
    return Redirect(op=op, target=target, fd=fd, body=rt.body)


# --- flat fallback ----------------------------------------------------------------

_FLAT_SPLIT = frozenset(" \t\n\r\f\v;&|()<>`")


def flat_words(command: str) -> List[str]:
    """Every word in ``command`` without reading its structure.

    A single linear pass: quote characters and backslashes are removed (so
    adjacent quoted pieces join), a backslash-newline is dropped, ``$'...'``
    is decoded, and the text is split on whitespace and every shell operator
    character, including inside quotes. Words inside substitutions,
    here-docs and nested ``-c`` strings therefore come out like any other
    word, at any depth. Deliberately over-inclusive; it never raises.

    For callers when ``parse`` returns ``complete=False``: look in these words
    for sensitive paths or command names instead of trusting a partial
    structure."""
    if not isinstance(command, str):
        return []
    s, n = command, len(command)
    out: List[str] = []
    cur: List[str] = []

    def push(ch: str) -> None:
        if ch in _FLAT_SPLIT:
            if cur:
                out.append("".join(cur))
                cur.clear()
        else:
            cur.append(ch)

    i = 0
    while i < n:
        c = s[i]
        if c == "$" and i + 1 < n and s[i + 1] == "'":
            i += 2
            cut = False
            while i < n and s[i] != "'":
                ch = s[i]
                if ch == "\\" and i + 1 < n:
                    e = s[i + 1]
                    i += 2
                    if e in _ANSI:
                        ch = _ANSI[e]
                    elif e in "xuU":
                        width = {"x": 2, "u": 4, "U": 8}[e]
                        j = i
                        while j < n and j - i < width and s[j] in "0123456789abcdefABCDEF":
                            j += 1
                        ch = _chr(int(s[i:j], 16)) if j > i else e
                        i = j
                    elif e in "01234567":
                        j = i
                        while j < n and j - i < 2 and s[j] in "01234567":
                            j += 1
                        ch = _chr(int(e + s[i:j], 8))
                        i = j
                    elif e == "c" and i < n:
                        ch = _chr(ord(s[i]) & 0x1F)
                        i += 1
                    else:
                        ch = e
                else:
                    i += 1
                if ch == "\x00":
                    cut = True
                if not cut:
                    push(ch)
            i += 1
            continue
        if c == "\\" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            continue
        if c == "$" and i + 1 < n and s[i + 1] in "('\"":
            i += 1
            continue
        if c in "'\"\\":
            i += 1
            continue
        push(c)
        i += 1
    push(" ")
    return _flat_braces(out)


_FLAT_BRACE_WORD = 4096     # longest word whose braces are expanded
_FLAT_BRACE_PER_WORD = 64   # alternatives per word
_FLAT_BRACE_TOTAL = 4096    # alternatives added for the whole command
_BRACE_PIECES = re.compile(r"[{},]")


def _flat_braces(words: List[str]) -> List[str]:
    """Add brace alternatives of each word; past the bounds, add the pieces
    between braces and commas instead."""
    out: List[str] = []
    budget = _FLAT_BRACE_TOTAL
    for w in words:
        out.append(w)
        if "{" not in w or "}" not in w or ("," not in w and ".." not in w):
            continue
        alts = None
        if len(w) <= _FLAT_BRACE_WORD and budget > 0:
            alts = _brace_expand(w, min(_FLAT_BRACE_PER_WORD, budget))
        if alts is None:
            out.extend(p for p in _BRACE_PIECES.split(w) if p)
        else:
            budget -= len(alts)
            out.extend(a for a in alts if a != w)
    return out


# --- entry point ------------------------------------------------------------------


def parse(command: str, *, cwd: Optional[str] = None, home: str = "~", max_len: int = 200_000,
          max_depth: int = 4, max_commands: int = 256) -> ParsedCommand:
    """Parse one shell command string. Never raises. ``complete`` is False
    when a limit was hit, something could not be read, or a construct is
    outside the model (see ``unmodelled``). Pass the real home directory as
    ``home`` when it is known (see ``shell_paths``).

    Cost is linear in the input. At the default limits a 200,000-character
    command parses in well under 0.3 s; raising ``max_len`` or
    ``max_commands`` raises the cost in proportion. The limits are fixed for
    the whole call: nested shells, substitutions and code taken from
    arguments share one command count, one depth limit and one budget for
    re-reading nested text, and never raise them."""
    if not isinstance(command, str):
        return ParsedCommand([], False, ["input is not a string"])
    if len(command) > max_len:
        return ParsedCommand([], False, ["input longer than max_len"])
    ctx = _Ctx(command, max_depth, max_commands, home, budget=max_len)
    start_cwd = None
    if cwd:
        expanded = _expand_home(cwd, home)
        start_cwd = _norm(expanded) if _rooted(expanded) and "$" not in expanded else None
    try:
        tokens = _Lexer(command, 0, ctx).run()
        _Parser(tokens, 0, ctx, _State(start_cwd)).run()
    except RecursionError:
        ctx.fail("nesting too deep")
    except Exception:  # noqa: BLE001 - the contract is "never raises"; incomplete means unknown
        ctx.fail("parser error")
    return ParsedCommand(ctx.commands, ctx.complete, ctx.notes, ctx.assignments, ctx.env_tampered,
                         ctx.unmodelled, ctx.net_fd_opened)
