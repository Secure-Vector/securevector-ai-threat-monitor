"""Text an agent controls is read in time that grows with its length, not
with its square.

Each case builds a long adversarial input (50 KB and 200 KB) for one reader
and requires it to finish within the budget (best of three), and checks the
reader still gives the same answer as the pattern it replaced on ordinary
inputs. The replaced patterns are kept here only as the reference.
"""

import os
import re
import time

import pytest

from securevector.app.services import action_rules, call_rules, credential_values, tool_inputs
from securevector.core import shell_facts, shell_paths
from securevector.core.egress import own_port

SIZES = (50_000, 200_000)
BUDGET = 0.15 * (4 if os.environ.get("CI") else 1)


def _best_of_three(fn):
    best = None
    for _ in range(3):
        start = time.perf_counter()
        fn()
        took = time.perf_counter() - start
        best = took if best is None else min(best, took)
    return best


# -- patch headers -----------------------------------------------------------

_OLD_PATCH = re.compile(r"^[ \t]*\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$|^[ \t]*\*\*\* Move to: (.+?)\s*$", re.M)

PATCHES = [
    "*** Begin Patch\n*** Add File: src/a.py\n+x\n*** End Patch",
    "*** Update File: b.txt  \n@@\n-a\n+b\n*** Move to: c.txt\n",
    "  *** Delete File: /tmp/x y.txt\t\n",
    "*** Add File:    \n",
    "*** Add File: a\r\n*** Update File: b\n",
    "no header here",
    "*** Update File: one\n*** Update File: two\n*** Update File: three",
    "\t*** Move to: ~/n.md\n\n",
    "*** Add File: x\n\n\n",
    "*** add file: lower\n*** Add File: ok",
]


@pytest.mark.parametrize("text", PATCHES)
def test_patch_paths_same_as_before(text):
    want = [((m.group(1) or m.group(2)).strip(), "write") for m in _OLD_PATCH.finditer(text)]
    assert tool_inputs.paths_of({"patch": text}, "patch") == want


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("lead", ["*** Add File: a", "*** Move to: a"])
def test_patch_header_with_long_spaces_is_linear(size, lead):
    text = lead + " " * size + "x"
    assert _best_of_three(lambda: tool_inputs.paths_of({"patch": text}, "patch")) < BUDGET


# -- for NAME in LIST --------------------------------------------------------

_OLD_FOR_IN = re.compile(r"\s+in\s+(.*?)\s*(?:;|\n|\bdo\b)", re.S)

FOR_INS = [
    " in a b c; do echo $f; done",
    " in a b c\ndo echo; done",
    " in  x   y   do echo",
    " in *.txt ; do",
    " in ;",
    " in \n foo",
    "  in\t\n  foo bar",
    " in a\n",
    " in $(ls) do",
    " in abc",
    " inx a; do",
    " in undo; redo do x",
    " in a   \n  ;",
]


@pytest.mark.parametrize("after", FOR_INS)
def test_for_in_list_same_as_before(after):
    m = _OLD_FOR_IN.match(after)
    assert shell_facts._for_in_list(after) == (m.group(1) if m else None)


@pytest.mark.parametrize("size", SIZES)
def test_for_in_with_long_spaces_is_linear(size):
    command = ("for f in " + " " * 4000 + "x ") * (size // 4010)
    assert _best_of_three(lambda: shell_facts.facts(command, cwd="/w", home="/h")) < BUDGET * 4


# -- shell variables in a glob ----------------------------------------------

_OLD_VAR = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")

VARS = ["$HOME/a", "${HOME}/b", "${a{b}c", "$1x", "${", "$", "a$b_c9-d", "${x}${y", "${{${{",
        "~/x/${A:-z}/$B", "plain"]


@pytest.mark.parametrize("text", VARS)
def test_vars_replaced_same_as_before(text):
    assert shell_paths._vars_to_any(text) == _OLD_VAR.sub("*", text)


@pytest.mark.parametrize("size", SIZES)
def test_vars_with_open_braces_are_linear(size):
    text = "${{" * (size // 3)
    assert _best_of_three(lambda: shell_paths._vars_to_any(text)) < BUDGET


# -- brace groups and digits next to a port range ----------------------------

_OLD_GROUP = re.compile(r"\{(?P<list>[^{}\s$]*,[^{}\s$]*)\}|\{(?P<a>-?\d{1,6})\.\.(?P<b>-?\d{1,6})\}"
                        r"|\[(?P<ga>\d{1,6})-(?P<gb>\d{1,6})\]")

GROUPS = ["{a,b}", "x{,}y", "{1..5}", "[1-9]", "{a,b,c}{d,e}", "{{,a}", "{a b,c}", "{$x,y}", "{,,,}",
          "nothing", "{a}{b,c}"]


@pytest.mark.parametrize("text", GROUPS)
def test_group_found_same_as_before(text):
    old, new = _OLD_GROUP.search(text), own_port._GROUP_RE.search(text)
    assert (old and (old.span(), old.groupdict())) == (new and (new.span(), new.groupdict()))


@pytest.mark.parametrize("text", ["abc12", "12", "", "a", "x00", "١٢"])
def test_trailing_digits_same_as_before(text):
    assert own_port._trailing_digits(text) == re.search(r"\d*$", text).group(0)


@pytest.mark.parametrize("size", SIZES)
def test_port_range_after_long_digits_is_linear(size):
    text = "curl http://localhost:" + "0" * size + "x{1..99999}/"
    assert _best_of_three(lambda: own_port.own_port_call(text, frozenset({8741}))) < BUDGET


@pytest.mark.parametrize("size", SIZES)
def test_brace_group_with_long_commas_is_linear(size):
    text = "curl http://localhost:{{," + "," * size
    assert _best_of_three(lambda: own_port.own_port_call(text, frozenset({8741}))) < BUDGET


# -- git add / commit of everything -----------------------------------------

_OLD_GIT_BROAD = re.compile(r"\bgit\s+(?:add\s+(?:[^;&|]*\s)?(?:-A|--all|-u|--update|\.)(?=\s|$)|"
                            r"commit\s+(?:[^;&|]*\s)?(?:-a|--all|-[a-zA-Z]*a[a-zA-Z]*)(?=\s|$))")

GITS = [
    "git add -A", "git add .", "git add src/a.py", "git add -A; echo", "git add x -u && git commit -m m",
    "git commit -am 'msg'", "git commit -m 'a b' -a", "git commit --amend", "git commit -m x;",
    "git add .;git push", "cd x && git  add\t--all\n", "legit add -A", "/usr/bin/git add --update",
    "git commit -m x -a|cat", "git add -Ax", "git commit -sa", "echo; git add file .", "git commit -a\n",
    "git add -A -- x | git commit -a", "git stash -a",
]


@pytest.mark.parametrize("command", GITS)
def test_git_broad_same_as_before(command):
    assert call_rules._git_broad(command) == bool(_OLD_GIT_BROAD.search(command))


@pytest.mark.parametrize("size", SIZES)
def test_git_broad_long_inputs_are_linear(size):
    cases = ["git commit -" + "a" * size + "1;", "git commit " + "  " * (size // 2) + "x;",
             "git add " * (size // 8) + "x;", "git commit " + "-a1 " * (size // 4) + ";"]
    for command in cases:
        assert _best_of_three(lambda: call_rules._git_broad(command)) < BUDGET


# -- KEY=value lines in a credential file ------------------------------------

_OLD_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*?)\s*$")

ENV_FILES = [
    "A=1\nB = two  \n", "export TOKEN='abc def'\n", "x: y\n", "EMPTY=   \n", "  K.v-1 :\tval\t\n",
    "# c=1\nP=q r s", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY\n", "1A=bad\n", "N=\"q\"  ",
    "password = hunter2hunter2\n",
]


@pytest.mark.parametrize("text", ENV_FILES)
def test_env_lines_same_as_before(text):
    found = []
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";", "//")):
            continue
        m = _OLD_ENV_LINE.match(line)
        if m:
            found.append((m.group(1), m.group(2)))
    new = []
    for line in text.splitlines():
        m = credential_values._ENV_LINE.match(line)
        if m and not line.lstrip().startswith(("#", ";", "//")):
            new.append((m.group(1), m.group(2).rstrip()))
    assert new == found


@pytest.mark.parametrize("size", (20_000, credential_values.MAX_BYTES - 8))
def test_env_line_with_long_spaces_is_linear(size):
    text = "A=x" + " " * size + "y\n"
    assert _best_of_three(lambda: credential_values.extract_values(text, ".env")) < BUDGET


# -- chmod mode clauses ------------------------------------------------------

@pytest.mark.parametrize("words,want", [
    (["chmod", "o+w", "f"], True), (["chmod", "a=rwx", "f"], True), (["chmod", "+w", "f"], False),
    (["chmod", "u+w", "f"], False), (["chmod", "g-w", "f"], False), (["chmod", "777", "f"], True),
    (["chmod", "755", "f"], False), (["chmod", "u+s", "f"], True), (["chmod", "go=r", "f"], False),
    (["chmod", "u+x,o+w", "f"], True), (["chmod", "ab+w", "f"], False),
])
def test_risky_mode_same_as_before(words, want):
    assert action_rules._risky_mode(words) is want


@pytest.mark.parametrize("size", SIZES)
def test_risky_mode_long_clause_is_linear(size):
    words = ["chmod", "a" * size, "f"]
    assert _best_of_three(lambda: action_rules._risky_mode(words)) < BUDGET
