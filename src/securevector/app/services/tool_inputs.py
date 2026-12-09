"""
Reading a tool call's input: the shell command text, the working folder it
names, the paths a file tool touches and what kind of file tool it is.
Shared by the action rules and the sequence rules.
"""

from __future__ import annotations

import functools
import json
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Mapping, Optional, Tuple

from securevector.core.shell_parse import parse

# File tools: name (or the suffix of an MCP tool name) to what it does.
FILE_TOOLS = {
    # reads
    "read": "read", "read_file": "read", "view": "read", "view_file": "read", "notebookread": "read",
    "read_text_file": "read", "read_multiple_files": "read", "read_media_file": "read",
    "get_file_contents": "read",
    # writes
    "write": "write", "edit": "write", "multiedit": "write", "notebookedit": "write", "write_file": "write",
    "edit_file": "write", "create": "write", "create_file": "write", "replace": "write",
    "replace_file_content": "write", "str_replace_editor": "write", "str_replace_based_edit_tool": "write",
    # Antigravity's write tools.
    "write_to_file": "write", "multi_replace_file_content": "write",
    # other
    "apply_patch": "patch", "patch": "patch",
    "move_file": "move",
    "delete_file": "delete",
    "grep": "search",
}
# MCP tools are judged by these name suffixes (``mcp__<server>__<suffix>``).
MCP_FILE_SUFFIXES = (
    "read_file", "read_text_file", "read_multiple_files", "read_media_file", "get_file_contents",
    "write_file", "edit_file", "create_file", "move_file", "delete_file",
)
PATH_KEYS = ("file_path", "path", "filePath", "notebook_path", "target_file", "TargetFile", "AbsolutePath",
             "absolute_path")
MULTI_PATH_KEYS = ("paths",)
# Other MCP servers name the path with these; a ``uri`` counts only as file://.
EXTRA_PATH_KEYS = ("file", "filename", "uri")
MOVE_KEYS = (("source", "destination"), ("src", "dst"))
# Codex's apply_patch hook sends the patch text in ``command``.
PATCH_KEYS = ("input", "patch", "patchText", "patch_text", "command")
COMMAND_KEYS = ("command", "cmd", "script", "CommandLine", "command_line")
# Headers may be indented (a patch pasted inside other text).
# The name runs to the end of its line; the caller strips the blanks around
# it. A greedy run with no trailing pattern keeps this linear in the text.
_PATCH_HEADER = re.compile(r"^[ \t]*\*\*\* (?:Add|Update|Delete) File: (.+)$|^[ \t]*\*\*\* Move to: (.+)$",
                           re.M)
SHELL_NAMES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "yash", "fish", "csh", "tcsh", "source", ".",
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "perl", "ruby", "php", "lua",
    "deno", "bun", "pwsh", "powershell", "osascript", "tclsh", "irb", "iex", "invoke-expression",
})

# ------------------------------------------------------------ command forms
#
# One path for shell commands. An argv list becomes one shell string
# (``shlex.join``) and is judged like a string command. ``command_forms``
# adds the forms the parser cannot see by itself: the positional parameters
# of ``SHELL -c SCRIPT NAME ARGS...``, the arguments handed to inline
# interpreter code, and the patch of an ``apply_patch`` run anywhere in the
# command. The rules judge every form; the strictest answer wins.

_POSITIONAL_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "yash", "fish"})
_PIPE_TEXT_SOURCES = frozenset({"printf", "echo", "print"})
_POS_REF = re.compile(r"\$(?:[0-9@*]|\{[!#]?[0-9@*])")
_FORMS_CAP = 24
_FORMS_CHARS = 100_000     # derived text judged per command, in total
_PATHS_CAP = 64
_FORMS_DEPTH = 2


@dataclass
class CommandForms:
    """What the rules judge for one shell command string."""

    forms: List[str]                                      # the command first, then derived commands
    patches: List[Tuple[str, Optional[str]]] = field(default_factory=list)   # (patch text, folder)
    paths: List[str] = field(default_factory=list)        # arguments handed to inline code
    unknown: Optional[str] = None                         # a form the reader does not model
    pipe_code: Optional[str] = None                       # formatted text piped into a shell
    chars: int = 0                                        # derived text so far
    literals: List[str] = field(default_factory=list)     # string literals from code bodies
    code_args: List[str] = field(default_factory=list)    # arguments handed to inline code, as commands
    deletes: List[str] = field(default_factory=list)      # literal paths in code that deletes
    reads: List[str] = field(default_factory=list)        # home key paths built in code (judged as reads)
    commands: list = field(default_factory=list)          # every parsed command (shell_parse.Simple)


def _inline_spec(name: str) -> Optional[Tuple[frozenset, str]]:
    """(inline-code options, letters that end a short-option cluster)."""
    if name.startswith(("python", "pypy")):
        return frozenset({"-c"}), "c"
    if name in ("node", "nodejs"):
        return frozenset({"-e", "--eval", "-p", "--print"}), ""
    if name == "perl":
        return frozenset({"-e", "-E"}), "eE"
    if name == "ruby":
        return frozenset({"-e"}), "e"
    if name == "php":
        return frozenset({"-r"}), ""
    if name == "bun":
        return frozenset({"-e", "--eval"}), ""
    return None


def _inline_args(name: str, argv: List[str]) -> Optional[List[str]]:
    """The arguments after an interpreter's inline code, or None when the
    command runs no inline code. The option may sit after options that take
    a value (``python3 -W ignore -c CODE``): the first inline option counts."""
    if name == "deno":
        return argv[3:] if len(argv) > 2 and argv[1] == "eval" else None
    spec = _inline_spec(name)
    if spec is None:
        return None
    flags, cluster = spec
    for i in range(1, len(argv) - 1):
        a = argv[i]
        if a in flags or (cluster and len(a) > 2 and a[0] == "-" and a[1] != "-"
                          and a[-1] in cluster and a[1:].isalpha()):
            return argv[i + 2:]
    return None


def _shell_script_at(argv: List[str]) -> Tuple[Optional[str], int]:
    """("c", index of SCRIPT) for ``SHELL [options] -c SCRIPT``, ("s", index
    of the first argument) for ``SHELL -s ARGS``, else (None, index)."""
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
        return "c", i
    return ("s" if sflag else None), i


def _fill_positionals(script: str, words: List[str]) -> Tuple[str, bool]:
    """SCRIPT with ``$0``-``$9``, ``${N}``, ``$@``, ``$*``, ``${@}`` and
    ``${*}`` replaced by the shell-quoted ``words`` (``words[0]`` is ``$0``).
    One pass, linear in the script. The flag is False when the script uses a
    positional form this does not model (``${1:-x}``, ``${!#}``, ``${@:2}``)."""
    out: List[str] = []
    modelled = True
    i, n, state = 0, len(script), ""
    rest = words[1:]
    while i < n:
        ch = script[i]
        if state == "'":
            j = script.find("'", i)
            if j < 0:
                out.append(script[i:])
                break
            out.append(script[i:j + 1])
            i, state = j + 1, ""
            continue
        if ch == "\\":
            out.append(script[i:i + 2])
            i += 2
            continue
        if ch == "'" and not state:
            state = "'"
        elif ch == '"':
            state = "" if state == '"' else '"'
        elif ch == "$" and i + 1 < n:
            nxt, token, length = script[i + 1], None, 0
            if nxt in "0123456789@*":
                token, length = nxt, 2
            elif nxt == "{":
                close = script.find("}", i + 2)
                inner = script[i + 2:close] if close > 0 else ""
                if inner in ("@", "*") or (inner.isascii() and inner.isdigit()):
                    token, length = inner, close - i + 1
                elif inner[:1] and inner[:1] in "0123456789@*!":
                    modelled = False
            if token is not None:
                if token in ("@", "*"):
                    text = shlex.join(rest)
                else:
                    k = int(token)
                    text = shlex.quote(words[k]) if k < len(words) else ""
                out.append('"' + text + '"' if state == '"' else text)
                i += length
                continue
        out.append(ch)
        i += 1
    return "".join(out), modelled


def _changes_positionals(script: str) -> bool:
    """The script runs ``set --``/``set ARGS``, ``shift`` or ``eval``."""
    try:
        parsed = parse(script)
    except Exception:  # noqa: BLE001 - unreadable counts as changing them
        return True
    if not parsed.complete:
        return True
    for c in parsed.commands:
        if c.name in ("shift", "eval"):
            return True
        if c.name == "set" and len(c.argv) > 1 and ("--" in c.argv or c.argv[1][:1] not in "-+"):
            return True
    return False


_PRINTF_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b",
                   "f": "\f", "r": "\r", "v": "\v", "e": "\x1b", "E": "\x1b"}
_PRINTF_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|0?[0-7]{1,3}|.)", re.S)
_PRINTF_CONV = re.compile(r"%(%|[sbdi])")


def _printf_unescape(text: str) -> str:
    def one(m: "re.Match") -> str:
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16))
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        return _PRINTF_ESCAPES.get(e, "\\" + e)
    return _PRINTF_ESCAPE.sub(one, text)


def printf_output(argv: List[str]) -> Optional[str]:
    """What ``printf FORMAT [ARGS...]`` prints, or None when the format uses
    more than ``%s``, ``%b``, ``%d``, ``%i`` and ``%%`` or printf is not
    plainly printing (``-v``). The format is reused while arguments remain,
    as the shell does. Linear in the input."""
    args = argv[1:]
    if args[:1] == ["--"]:
        args = args[1:]
    if not args or args[0].startswith("-"):
        return None
    fmt, rest = args[0], args[1:]
    if "%" in _PRINTF_CONV.sub("", fmt):
        return None
    convs = [m.group(1) for m in _PRINTF_CONV.finditer(fmt)]
    used = sum(1 for c in convs if c != "%")
    out: List[str] = []
    k = 0
    while True:
        def fill(m: "re.Match") -> str:
            nonlocal k
            c = m.group(1)
            if c == "%":
                return "%"
            value = rest[k] if k < len(rest) else ""
            k += 1
            return _printf_unescape(value) if c == "b" else value
        parts = _PRINTF_CONV.split(fmt)
        # split yields text, conv, text, conv, ...: escapes apply to the text only.
        for idx, piece in enumerate(parts):
            if idx % 2 == 0:
                out.append(_printf_unescape(piece))
            else:
                out.append(fill(_PRINTF_CONV.match("%" + piece)))
        if not used or k >= len(rest):
            break
    return "".join(out)


def _fits(out: CommandForms, words: List[str], extra: int = 0) -> bool:
    """The derived forms of ``words`` fit the size budget; when they do not,
    the command is unknown (checked before building them, so an oversized
    argument list costs one pass)."""
    size = extra + sum(len(w) + 1 for w in words)
    if out.chars + size > _FORMS_CHARS:
        out.unknown = out.unknown or "too many nested command forms"
        return False
    return True


# ----------------------------------------------------------- code bodies
#
# Code handed to an interpreter the rules do not parse (python, node, perl,
# ruby, php, awk, osascript, lua, a Makefile, a shell reading /dev/stdin) is
# read for its string literals: each literal is judged as a shell command and
# as a path. Strings the code builds at run time (concatenation, decoding,
# formatting) are not seen: this is a net for the common harmful calls, not
# a reading of the program.

_CODE_INTERPRETERS = frozenset({
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "deno", "bun", "perl", "ruby", "irb",
    "php", "lua", "luajit", "tclsh", "wish", "rscript", "swift", "expect", "osascript", "pwsh", "powershell",
    "awk", "gawk", "mawk", "nawk", "julia", "groovy", "jshell",
})
_INLINE_CODE_FLAGS = {
    "python": ("-c",), "pypy": ("-c",), "node": ("-e", "--eval", "-p", "--print"),
    "nodejs": ("-e", "--eval", "-p", "--print"), "bun": ("-e", "--eval"), "perl": ("-e", "-E"),
    "ruby": ("-e",), "irb": ("-e",), "php": ("-r",), "lua": ("-e",), "luajit": ("-e",), "rscript": ("-e",),
    "expect": ("-c",), "osascript": ("-e",), "pwsh": ("-c", "-command"), "powershell": ("-c", "-command"),
    "julia": ("-e",), "groovy": ("-e",), "swift": ("-e",),
}
_STDIN_PATHS = frozenset({"/dev/stdin", "/dev/fd/0", "-"})
_TRIPLE_QUOTES = ("'" * 3, '"' * 3)
_LITERAL_CAP = 128
_LITERAL_MAX = 4096
_BODY_PATH = re.compile(r"(?<![\w.$])[~/][^\s'\"`;,()\[\]{}<>|&*?]*")
_BODY_PATHS_CAP = 64
_DELETE_WORDS = re.compile(r"rmtree|unlink|remove|rmSync|rmdirSync|rm_rf|rmdir|delete|\brm\b", re.I)
_PRINT_CALL = re.compile(r"(?:\bprint|\bprintln|\bprintf|\bputs|\becho|\bsay|console\.(?:log|info|warn|error)"
                         r"|\blog(?:ger)?\.(?:info|debug|warning|warn|error)|System\.out\.println)\s*\(?\s*$")
_DECODERS = re.compile(r"(?<![\w.-])(?:base64|base32|basenc|xxd|openssl|rev|tr|gunzip|gzip|zcat|bzcat|xzcat|"
                       r"uudecode|iconv|printf)(?![\w.-])")
_VAR_WORD = re.compile(r"^\$\{?\w+\}?$")


def _inline_code(name: str, argv: List[str]) -> List[str]:
    """The inline code arguments of an interpreter command."""
    if name == "deno":
        return argv[2:3] if len(argv) > 2 and argv[1] == "eval" else []
    if name in ("awk", "gawk", "mawk", "nawk"):
        j = 1
        while j < len(argv) and argv[j].startswith("-") and argv[j] != "--":
            if argv[j] in ("-f", "--file") or argv[j].startswith("-f"):
                return []
            j += 2 if argv[j] in ("-F", "-v") else 1
        if argv[j:j + 1] == ["--"]:
            j += 1
        return argv[j:j + 1]
    key = "python" if name.startswith("python") else "pypy" if name.startswith("pypy") else name
    flags = _INLINE_CODE_FLAGS.get(key)
    if not flags:
        return []
    out = []
    for i in range(1, len(argv) - 1):
        a = argv[i]
        if a.lower() in flags or (key in ("python", "pypy", "perl", "ruby") and len(a) > 2 and a[0] == "-"
                                  and a[1] != "-" and a[1:].isalpha() and a[-1] in "ceE"):
            out.append(argv[i + 1])
            if key != "osascript":
                break
    return out


def _stdin_bodies(c, parsed) -> List[str]:
    """Text fed to ``c`` on standard input: a heredoc, a here-string, or
    the output of ``echo``/``printf`` piped straight into it."""
    bodies = []
    for r in c.redirects:
        if r.op in ("<<", "<<-") and r.body is not None:
            bodies.append(r.body)
        elif r.op == "<<<" and r.target:
            bodies.append(r.target)
    if c.position > 0:
        up = next((p for p in parsed.commands if p.pipeline == c.pipeline and p.position == c.position - 1
                   and p.depth == c.depth), None)
        if up is not None and not up.dynamic and not up.subst:
            if up.name == "echo":
                bodies.append(" ".join(w for w in up.argv[1:] if w not in ("-n", "-e", "-E")))
            elif up.name == "printf":
                printed = printf_output(list(up.argv))
                if printed is not None:
                    bodies.append(printed)
    return bodies


def _code_bodies(c, parsed) -> List[Tuple[str, str]]:
    """(kind, text) for code ``c`` runs that the shell parser does not read:
    "shell" (``. /dev/stdin``), "make" (``make -f -``) or "code"."""
    argv, name = list(c.argv), c.name
    if name in (".", "source") and len(argv) > 1 and argv[1] in _STDIN_PATHS:
        return [("shell", b) for b in _stdin_bodies(c, parsed)]
    if name in ("make", "gmake"):
        for i, a in enumerate(argv[1:-1], 1):
            if a in ("-f", "--file", "--makefile") and argv[i + 1] in _STDIN_PATHS:
                return [("make", b) for b in _stdin_bodies(c, parsed)]
        return []
    base = "python" if name.startswith("python") else name
    if base not in _CODE_INTERPRETERS:
        return []
    return [("code", b) for b in _inline_code(name, argv) + _stdin_bodies(c, parsed)]


def _make_recipes(body: str) -> List[str]:
    """The recipe lines of a Makefile (tab-indented), as shell commands."""
    out = []
    for line in body.split("\n"):
        if line.startswith("\t"):
            cmd = line[1:].lstrip("@-+ \t")
            if cmd.strip():
                out.append(cmd)
    return out


def _string_literals(body: str) -> List[Tuple[int, int, str]]:
    """(start, end, text) of each quoted literal in ``body``: single, double,
    backtick and triple-quoted. One linear pass: a quote with no closing
    match ends the scan for that quote kind."""
    out: List[Tuple[int, int, str]] = []
    dead: set = set()
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch not in "'\"`":
            i += 1
            continue
        q = body[i:i + 3] if body[i:i + 3] in _TRIPLE_QUOTES else ch
        if q in dead:
            i += 1
            continue
        j, k = i + len(q), -1
        while True:
            k = body.find(q, j)
            if k < 0:
                break
            back = 0
            while k - back - 1 >= j and body[k - back - 1] == "\\":
                back += 1
            if back % 2 == 0:
                break
            j = k + 1
        if k < 0:
            dead.add(q)
            i += 1
            continue
        out.append((i, k + len(q), body[i + len(q):k]))
        i = k + len(q)
    return out


_SSH_KEY_SUFFIX = re.compile(r"(?:^|/)(\.ssh/id_[A-Za-z0-9_-]+)$")


def _home_key_suffixes() -> tuple:
    from securevector.app.services.credential_paths import HOME_CREDENTIAL_FILES

    return tuple(p[1:] for p in HOME_CREDENTIAL_FILES if p.startswith("~/") and "*" not in p)


def _home_key_path(text: str) -> Optional[str]:
    """``~/<suffix>`` when a code literal ends with a home-level private
    key or credential path (``/.ssh/id_ed25519``, ``.ssh/id_rsa``,
    ``/.aws/credentials``) that is not already a full path; None otherwise.
    Public keys, ``config`` and ``known_hosts`` are not keys."""
    t = text.strip()
    if not t or t.startswith("~"):
        return None
    m = _SSH_KEY_SUFFIX.search(t)
    if m and not m.group(1).endswith(".pub"):
        return "~/" + m.group(1)
    for suffix in _home_key_suffixes():
        if t == suffix[1:] or t.endswith(suffix):
            return "~" + suffix
    return None


def _scan_code(body: str, out: CommandForms) -> None:
    """Judge the literals of a code body: as commands, as paths, and joined
    when they are listed together (``["rm", "-rf", home]``)."""
    deletes = bool(_DELETE_WORDS.search(body))

    def command(text: str) -> None:
        if not text.strip() or text in out.literals:
            return
        if len(out.literals) >= _LITERAL_CAP:
            out.unknown = out.unknown or "too much inline code to read"
            return
        out.literals.append(text)

    def path(text: str) -> None:
        if text in out.paths or len(out.paths) >= _PATHS_CAP + _BODY_PATHS_CAP:
            return
        out.paths.append(text)
        if deletes and text not in out.deletes:
            out.deletes.append(text)
        # The home folder computed at run time (os.homedir()+'/.ssh/id_rsa',
        # Path.home()/'.ssh/id_rsa'): the key path is in the literal.
        # Judged as a read only, like the same read in the shell.
        home = _home_key_path(text)
        if home and home not in out.reads and len(out.reads) < _BODY_PATHS_CAP:
            out.reads.append(home)

    run: List[str] = []
    prev_end = None
    printed: List[Tuple[int, int]] = []
    for start, end, text in _string_literals(body) + [(len(body) + 1, len(body) + 1, None)]:
        if text is not None and _PRINT_CALL.search(body[max(0, start - 48):start]):
            # Only shown (print, console.log, puts, echo): not judged.
            printed.append((start, end))
            if len(run) > 1:
                command(" ".join(run))
                command(shlex.join(run))
            run, prev_end = [], None
            continue
        joined = prev_end is not None and text is not None and body[prev_end:start].strip() == ","
        if not joined:
            if len(run) > 1:
                command(" ".join(run))
                command(shlex.join(run))
            run = []
        if text is None:
            break
        run.append(text)
        prev_end = end
        if len(text) > _LITERAL_MAX:
            continue
        if any(ch.isspace() for ch in text.strip()):
            command(text)
        elif "/" in text or text.startswith("~"):
            path(text)
    found = 0
    for m in _BODY_PATH.finditer(body):
        if found >= _BODY_PATHS_CAP:
            break
        token = m.group(0)
        if any(a <= m.start() < b for a, b in printed):
            continue
        if len(token) > 1 and token not in out.paths:
            found += 1
            path(token)


def _shell_word_forms(text: str, parsed, out: CommandForms) -> List[str]:
    """Shell forms the parser leaves as words: ``set --`` with ``"$@"``,
    brace expansion, aliases, a variable command word after an ``IFS``
    change and a command name made by a decoder."""
    from securevector.core.shell_paths import brace_expand

    derived: List[str] = []
    commands = parsed.commands
    sets = [c for c in commands if c.name == "set" and len(c.argv) > 1
            and ("--" in c.argv or c.argv[1][:1] not in "-+")]
    if sets and _POS_REF.search(text):
        if len(sets) > 1 or any(c.name in ("shift", "eval") for c in commands):
            out.unknown = out.unknown or "positional parameters changed by set, shift or eval"
        args = sets[0].argv[1:]
        if args[:1] == ["--"]:
            args = args[1:]
        if _fits(out, args, len(text)):
            filled, modelled = _fill_positionals(text, ["sh"] + args)
            if not modelled:
                out.unknown = out.unknown or "positional parameters the reader does not model"
            derived += [filled] + _joined(args)
    aliases = {}
    ifs = any(a.name == "IFS" for a in parsed.assignments)
    for c in commands:
        argv = list(c.argv)
        if any("{" in w and "}" in w for w in argv):
            words: List[str] = []
            for w in argv:
                alts = brace_expand(w, 64) if ("{" in w and "}" in w) else None
                # brace_expand yields the alternatives last first.
                words += list(reversed(alts)) if alts else [w]
            if words != argv:
                derived += _joined(words)
        if c.name == "alias":
            for a in argv[1:]:
                key, eq, value = a.partition("=")
                if eq and value.strip():
                    aliases[key] = value
                    derived.append(value)
        elif c.name in aliases and not c.name_dynamic:
            derived.append(aliases[c.name] + (" " + " ".join(argv[1:]) if argv[1:] else ""))
        if c.name_dynamic and argv:
            head = argv[0]
            if ("$(" in head or "`" in head) and _DECODERS.search(head):
                out.pipe_code = out.pipe_code or "a command name made by a decoder"
            elif ifs and _VAR_WORD.match(head):
                out.unknown = out.unknown or "a command word split by a changed IFS"
    return derived


def _joined(words: List[str]) -> List[str]:
    """Words run as a command: as typed (``~`` and globs live) and as the
    shell would split them."""
    if not words:
        return []
    return [" ".join(words), shlex.join(words)]


def _collect_forms(text: str, cwd: Optional[str], out: CommandForms, depth: int) -> None:
    try:
        parsed = parse(text, cwd=cwd)
    except Exception:  # noqa: BLE001 - the command as given is still judged
        return
    found_patch = False
    derived: List[str] = []
    out.commands.extend(parsed.commands)
    derived += _shell_word_forms(text, parsed, out)
    for c in parsed.commands:
        argv, name = list(c.argv), c.name
        for kind, body in _code_bodies(c, parsed):
            if kind == "shell":
                derived.append(body)
            else:
                if kind == "make":
                    derived += _make_recipes(body)
                _scan_code(body, out)
        if name == "apply_patch":
            for r in c.redirects:
                if r.op in ("<<", "<<-") and r.body is not None:
                    out.patches.append((r.body, c.cwd))
                    found_patch = True
                elif r.op == "<<<" and r.target:
                    out.patches.append((r.target, c.cwd))
                    found_patch = True
            for a in argv[1:]:
                out.patches.append((a, c.cwd))
                found_patch = True
        if name in _POSITIONAL_SHELLS:
            mode, at = _shell_script_at(argv)
            if mode == "c" and at < len(argv):
                script, words = argv[at], argv[at + 1:]
                if _POS_REF.search(script) and _changes_positionals(script):
                    out.unknown = out.unknown or "positional parameters changed by set, shift or eval"
                if words and _fits(out, words, len(script)):
                    filled, modelled = _fill_positionals(script, words)
                    if not modelled:
                        out.unknown = out.unknown or "positional parameters the reader does not model"
                    derived += [script, filled] + _joined(words) + _joined(words[1:])
            elif mode == "s" and _fits(out, argv[at:]):
                derived += _joined(argv[at:])
            if c.stdin_code_unknown and c.reads_code_from \
                    and _PIPE_TEXT_SOURCES & set(c.reads_code_from):
                # ``printf FORMAT ARGS | sh`` with a plain format is read:
                # what it prints is judged as a command. Anything else is
                # text the reader cannot see.
                source = None
                if c.reads_code_from == ["printf"] and c.position > 0:
                    source = next((p for p in parsed.commands if p.pipeline == c.pipeline
                                   and p.position == c.position - 1 and p.name == "printf"), None)
                printed = printf_output(list(source.argv)) \
                    if source is not None and not source.dynamic and not source.subst else None
                if printed is None:
                    out.pipe_code = out.pipe_code or f"{c.reads_code_from[-1]} text sent to a shell"
                else:
                    derived.append(printed)
        extra = _inline_args(name, argv)
        if extra and _fits(out, extra):
            out.code_args += [j for j in _joined(extra) if j not in out.code_args]
            for a in extra:
                if not a.strip() or a in out.paths:
                    continue
                if len(out.paths) >= _PATHS_CAP:
                    out.unknown = out.unknown or "too many arguments handed to inline code"
                    break
                out.paths.append(a)
    if not found_patch and "apply_patch" in text and "*** " in text:
        # The parser did not find the patch: the whole text is read as one.
        out.patches.append((text, cwd))
    for form in derived:
        if not form or form in out.forms:
            continue
        out.chars += len(form)
        if len(out.forms) >= _FORMS_CAP or out.chars > _FORMS_CHARS:
            out.unknown = out.unknown or "too many nested command forms"
            return
        out.forms.append(form)
        if depth + 1 < _FORMS_DEPTH:
            _collect_forms(form, cwd, out, depth + 1)


def command_forms(command: str, cwd: Optional[str] = None) -> CommandForms:
    """Every form of one shell command string the rules judge: the command
    itself first. Never raises. Cached: the action rules and the sequence
    rules read the same call; callers only read the result."""
    return _command_forms_cached(command, cwd)


@functools.lru_cache(maxsize=8)
def _command_forms_cached(command: str, cwd: Optional[str]) -> CommandForms:
    out = CommandForms(forms=[command])
    try:
        _collect_forms(command, cwd, out, 0)
    except Exception:  # noqa: BLE001 - the command as given is still judged
        out.unknown = out.unknown or "the command forms could not be read"
    return out


@functools.lru_cache(maxsize=16)
def cached_facts(command: str, cwd: Optional[str], home: Optional[str]):
    """``shell_facts.facts`` shared by the action rules, the download memory
    and the sequence rules, which all read the same call: worked out once.
    Callers only read the result."""
    from securevector.core.shell_facts import facts

    return facts(command, cwd=cwd, home=home)


_DATA_HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_DATA_SINKS = frozenset({"cat", "tee"})


def data_heredoc(line: str, quoted_only: bool = True) -> Optional[Tuple[str, bool]]:
    """(delimiter, strip tabs) when ``line`` starts a here-document that is
    only data for ``cat``/``tee`` (to the screen or a file), not text fed on
    to a pipe, a shell or an interpreter. With ``quoted_only`` the delimiter
    must be quoted (``<<'EOF'``): then the body is not expanded either, so
    nothing in it runs."""
    m = _DATA_HEREDOC.search(line)
    if not m or "|" in line or "<<<" in line or (quoted_only and not m.group(2)):
        return None
    segment = re.split(r"[;&]", line[:m.start()])[-1].split()
    if not segment or segment[0].rsplit("/", 1)[-1] not in _DATA_SINKS:
        return None
    return m.group(3), m.group(1) == "-"


def strip_data_heredocs(text: str) -> str:
    """``text`` with the bodies of quoted data here-documents left out (the
    start line and the end line stay). Such a body is file content, never
    run, so reading it word by word only costs time. One pass over the
    lines."""
    if "<<" not in text:
        return text
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        data = data_heredoc(line)
        if data:
            delim, tabs = data
            while i < len(lines) and (lines[i].lstrip("\t") if tabs else lines[i]) != delim:
                i += 1
    return "\n".join(out)


def command_strings(tool_input: Mapping) -> List[str]:
    """One shell string per command key: an argv list joined with
    ``shlex.join``. Quoted data here-document bodies are left out (see
    ``strip_data_heredocs``)."""
    parts = []
    for key in COMMAND_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(strip_data_heredocs(value))
        elif isinstance(value, (list, tuple)) and value and all(isinstance(v, str) for v in value):
            parts.append(strip_data_heredocs(shlex.join(list(value))))
    return parts


def forms_text(tool_input: Mapping, cwd: Optional[str] = None) -> Optional[str]:
    """Every command form of every command key, one per line, for callers
    that judge one text (the sequence rules)."""
    parts: List[str] = []
    for text in command_strings(tool_input):
        parts += command_forms(text, cwd).forms
    return "\n".join(parts) if parts else None


def unreadable_command(tool_input: Mapping) -> bool:
    """A command key whose value cannot be turned into text to judge (a
    list with non-text items, a nested list, a mapping)."""
    for key in COMMAND_KEYS:
        value = tool_input.get(key)
        if value is None or isinstance(value, str):
            continue
        if isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
            continue
        return True
    return False


def command_text(tool_input: Mapping) -> Optional[str]:
    """Every command the input carries, one per line (an argv list joined
    with ``shlex.join``)."""
    parts = command_strings(tool_input)
    return "\n".join(parts) if parts else None


def shown_command(tool_input: Mapping) -> Optional[str]:
    """Every command the input carries as the person should read it: an
    argv list in full (``shlex.join``), one per line."""
    parts = []
    for key in COMMAND_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value)
        elif isinstance(value, (list, tuple)) and value and all(isinstance(v, str) for v in value):
            parts.append(shlex.join(list(value)))
        elif value is not None and not isinstance(value, str):
            # Not text to judge (the rules hold it): shown as it arrived.
            try:
                parts.append(json.dumps(value, ensure_ascii=False, default=str))
            except (TypeError, ValueError):
                parts.append(str(value))
    return "\n".join(parts) if parts else None


def input_workdir(tool_input: Mapping) -> Optional[str]:
    for key in ("workdir", "cwd", "working_directory", "Cwd"):
        value = tool_input.get(key)
        if isinstance(value, str) and value.startswith(("/", "~")):
            return value
    return None


def paths_of(args: Mapping, kind: str) -> List[Tuple[str, str]]:
    """(path, role) pairs for a file tool: role is read, write or delete."""
    out: List[Tuple[str, str]] = []
    if kind == "patch":
        for key in PATCH_KEYS:
            text = args.get(key)
            if isinstance(text, str):
                for m in _PATCH_HEADER.finditer(text):
                    out.append(((m.group(1) or m.group(2)).strip(), "write"))
        return out
    if kind == "move":
        for src_key, dst_key in MOVE_KEYS:
            if isinstance(args.get(src_key), str):
                out.append((args[src_key], "read"))
                out.append((args[src_key], "delete"))
            if isinstance(args.get(dst_key), str):
                out.append((args[dst_key], "write"))
        return out
    role = {"read": "read", "write": "write", "delete": "delete", "search": "read"}[kind]
    for key in PATH_KEYS + EXTRA_PATH_KEYS:
        value = args.get(key)
        if key == "uri" and isinstance(value, str):
            value = file_uri_path(value)
        if isinstance(value, str) and value.strip():
            out.append((value.strip(), role))
            break
    for key in MULTI_PATH_KEYS:
        value = args.get(key)
        if isinstance(value, (list, tuple)):
            out += [(v, role) for v in value if isinstance(v, str) and v.strip()]
    return out


def file_uri_path(uri: str) -> Optional[str]:
    """The local path of a ``file://`` URI; None for any other scheme."""
    try:
        parsed = urllib.parse.urlparse(uri.strip())
    except ValueError:
        return None
    if parsed.scheme.lower() != "file" or parsed.netloc.lower() not in ("", "localhost"):
        return None
    return urllib.parse.unquote(parsed.path) or None


def file_kind(name: str) -> Optional[str]:
    if name in FILE_TOOLS:
        return FILE_TOOLS[name]
    if name.startswith("mcp__"):
        suffix = name.rsplit("__", 1)[-1]
        if suffix in MCP_FILE_SUFFIXES:
            return FILE_TOOLS[suffix]
    return None
