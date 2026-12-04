"""Path checks are fast enough for commands that name thousands of files
(core/shell_paths.literal_prefilter, used by shell_facts.path_matches).

- Each credential and Guard pattern needs some literal text in a path to
  match; a path holding none of it is ruled out with one regex search.
- The answers are the same as the full glob comparison (checked over a
  corpus of paths and every pattern table the rules use).
- Timing, best of three. Measured on the development machine: the whole
  evaluation of ``git add`` with 3,000 paths 86 ms and 8,000 paths 232 ms;
  ``cp`` of 400 files 7 ms and ``rm -f`` of 1,500 paths 5 ms. Limits are
  about twice those. The 8,000-path evaluation runs without the route
  deadline here: through the route a busy machine may answer it with the
  in-time hold, which is the designed answer for a call too slow to read.
"""

import itertools
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.migrations import init_database_schema
from securevector.app.server.routes import egress as egress_routes
from securevector.app.services import action_rules as ar
from securevector.app.services import credential_paths as cp
from securevector.core import shell_facts
from securevector.core.shell_facts import PathUse

HOME = "/Users/me"
CWD = "/Users/me/proj"

PATTERN_SETS = [
    ar.GUARD_CONFIG_PATTERNS, ar.STARTUP_PATTERNS, ar.SYSTEM_SECRET_PATTERNS,
    tuple(cp.PRIVATE_KEY_PATTERNS), tuple(cp.GNUPG_KEY_PATTERNS), tuple(cp.HOME_CREDENTIAL_FILES),
]

PATHS = [
    "~/.ssh/id_rsa", "/Users/me/.ssh/id_ed25519", "~/.claude/settings.json", "/Users/me/.claude/plugins/x/y",
    "/Users/me/.codex/config.toml", "/Users/me/proj/.codex/config.toml", "/Users/me/proj/src/app.py",
    "/Users/me/.zshrc", "/Users/me/.bashrc", "/etc/shadow", "/etc/passwd", "/Users/me/.aws/credentials",
    "/Users/me/proj/.claude/settings.local.json", "/tmp/x", "/Users/me/.gnupg/private-keys-v1.d/a.key",
    "/Users/me/Library/Application Support/SecureVector/x.db", "/Users/me/.config/opencode/opencode.json",
    "/Users/me/.CLAUDE/Settings.json", "/Users/me/proj/README.md", "/Users/me/.netrc", "/Users/me/.npmrc",
    "/Users/me/.kube/config", "/Users/me/.docker/config.json", "/Users/me/.securevector/token",
    "/Users/me/proj/node_modules/a/index.js", "/private/etc/sudoers", "/Users/me/.profile",
    # folders: a whole-folder copy or recursive read reaches patterns under them
    "/Users/me", "/Users/me/.ssh", "/Users", "/", "~", "/Users/me/.claude", "/etc", "/Users/me/.config",
    "/Users/me/Library", "/Users/me/proj", "/Users/me/proj/src", "/Users/me/.gnupg", "/private",
    # home written as a variable
    "$HOME/.ssh/id_rsa", "${HOME}/.claude/settings.json", "$HOME", "$HOME/.zshrc", "${HOME}/proj/a.py",
]


def _uses(path):
    yield PathUse(path=path, resolved=True, pattern=False, how="arg", raw=path)
    yield PathUse(path=path, resolved=True, pattern=False, how="copy_source", raw=path)
    yield PathUse(path=path, resolved=True, pattern=False, recursive=True, how="arg", raw=path)
    yield PathUse(path=path, resolved=False, pattern=False, how="arg", raw=path)


@pytest.mark.parametrize("ci", [False, True])
def test_prefilter_gives_the_same_answers_as_the_full_comparison(monkeypatch, ci):
    mismatches = []
    for pats, path in itertools.product(PATTERN_SETS, PATHS):
        for use in _uses(path):
            monkeypatch.setattr(shell_facts, "_FAST_MATCH", True)
            fast = shell_facts.path_matches(use, pats, home=HOME, case_insensitive=ci)
            monkeypatch.setattr(shell_facts, "_FAST_MATCH", False)
            slow = shell_facts.path_matches(use, pats, home=HOME, case_insensitive=ci)
            if fast != slow:
                mismatches.append((path, use.how, use.recursive, pats[0]))
    assert mismatches == []


HEREDOC_WORDS = [w for i in range(4800) for w in f"Line {i} of the guide text here".split()] + [
    "cat", ">", "docs/big.md", "EOF"]
WORD_CASES = [
    HEREDOC_WORDS[:1500] + HEREDOC_WORDS[-4:],   # the full comparison is slow on all of it
    ["cat", "id_rsa"], ["cd", "~/.ssh", "&&", "cat", "id_ed25519"], ["cat", ".aws/credentials"],
    ["less", "/Users/me/.netrc"], ["cat", "~/.ssh/*"], ["cp", "secring.gpg", "/tmp"], ["echo", "credentials"],
    ["cat", ".npmrc"], ["vim", "config.json"], ["cat", "/Users/me/.kube/config"], ["cat", "$HOME/.ssh/id_rsa"],
]


@pytest.mark.parametrize("pats", PATTERN_SETS, ids=["guard", "startup", "secret", "key", "gnupg", "cred"])
def test_words_match_prefilter_gives_the_same_answers(monkeypatch, pats):
    for words in WORD_CASES:
        for ci in (False, True):
            ws = [w.lower() for w in words] if ci else words
            ps = [p.lower() for p in pats] if ci else list(pats)
            monkeypatch.setattr(shell_facts, "_FAST_MATCH", True)
            fast = shell_facts.words_match(ws, ps)
            monkeypatch.setattr(shell_facts, "_FAST_MATCH", False)
            slow = shell_facts.words_match(ws, ps)
            assert fast == slow, (words[:4], pats[0])


def test_words_match_is_fast_on_a_long_here_document():
    # 33,600 words of text against every credential pattern (it took 1.8 s).
    pats = tuple(cp.HOME_CREDENTIAL_FILES) + tuple(cp.PRIVATE_KEY_PATTERNS)
    best = _best(lambda: shell_facts.words_match(HEREDOC_WORDS, pats))
    assert best < 0.1, round(best, 3)


def _best(fn, n=3):
    best = 9e9
    for _ in range(n):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


@pytest.mark.parametrize("cmd, limit", [
    ("cp " + " ".join(f"src/f{i}.txt" for i in range(400)) + " build/", 0.05),
    ("rm -f " + " ".join(f"build/o{i}.o" for i in range(1500)), 0.05),
], ids=["cp_400", "rm_1500"])
def test_many_path_commands_decide_quickly(cmd, limit):
    from securevector.app.services import call_rules

    def both():
        # The action rules and the sequence rules' read check, as the route runs them.
        ar.decide("Bash", {"command": cmd + " "}, cwd=CWD, home=HOME)
        call_rules._read_info("Bash", {"command": cmd + " "}, CWD, HOME, set())

    elapsed = _best(both)
    assert elapsed < limit, round(elapsed, 3)


def _tree(tmp_path, n):
    proj = tmp_path / "proj"
    (proj / "src" / "pkg").mkdir(parents=True)
    for i in range(n):
        (proj / "src" / "pkg" / f"mod_{i}.py").touch()
    return str(proj)


def test_many_existing_paths_decide_quickly(tmp_path):
    # Paths that exist on disk are followed through links: the folder's
    # real path is worked out once, not once per path and per rule.
    from securevector.app.services import call_rules

    proj = _tree(tmp_path, 3000)
    cmd = "git add " + " ".join(f"src/pkg/mod_{i}.py" for i in range(3000))
    k = itertools.count()

    def both():
        c = f"{cmd} z{next(k)}"
        ar.decide("Bash", {"command": c}, cwd=proj, home=str(tmp_path))
        call_rules.prepare_note("Bash", {"command": c}, "sess-fast-0001", proj, str(tmp_path), "claude-code")

    elapsed = _best(both)
    assert elapsed < 0.12, round(elapsed, 3)


def test_links_are_still_followed_for_every_path(tmp_path):
    # Same answers as a full lookup per path: a link at the leaf, a linked
    # folder, a missing leaf in a real folder, a missing folder.
    import os

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("k")
    proj = tmp_path / "proj"
    (proj / "a").mkdir(parents=True)
    (proj / "a" / "plain.txt").write_text("x")
    os.symlink(home / ".ssh" / "id_ed25519", proj / "a" / "notes.txt")
    os.symlink(home / ".ssh", proj / "keys")
    cases = ["a/plain.txt", "a/notes.txt", "keys/id_ed25519", "a/missing.txt", "nofolder/x.txt", "keys/../a/plain.txt"]
    for raw in cases:
        use = cp.file_use(raw, str(proj), str(home))
        got = [u.path for u in cp.real_variants(use, raw, str(proj), str(home))]
        p = cp.expand_home(use.path, str(home))
        want = [use.path]
        if os.path.lexists(p) or os.path.lexists(os.path.dirname(p)):
            real = os.path.realpath(p)
            if real != p:
                want.append(cp.file_use(real, str(proj), str(home)).path)
        assert got == want, raw
    d = ar.decide("Bash", {"command": "cat a/notes.txt"}, cwd=str(proj), home=str(home))
    assert d is not None, "a link to a key is still a key read"


def test_the_sequence_rule_note_is_short_when_prepared(tmp_path):
    # The input-sized part of the note (what the call reads and sends) is
    # worked out in compute; the note in the commit is then short writes.
    import asyncio as _asyncio

    from securevector.app.services import call_rules

    inp = {"command": "git add " + " ".join(f"src/pkg/mod_{i}.py" for i in range(3000))}

    async def go():
        conn = DatabaseConnection(tmp_path / "note.db")
        await init_database_schema(conn)
        prepared = call_rules.prepare_note("Bash", inp, "sess-note-0001", CWD, call_rules._machine_home())
        best = 9e9
        for _ in range(3):
            t = time.perf_counter()
            await call_rules.after_evaluate(conn, "Bash", "claude-code", "sess-note-0001", inp, CWD, verified=False,
                                            response={"action": "allow"}, prepared=prepared)
            best = min(best, time.perf_counter() - t)
        await conn.disconnect()
        return best

    best = _asyncio.run(go())
    assert best < 0.01, round(best, 4)


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    conn = DatabaseConnection(tmp_path / "speed.db")
    await init_database_schema(conn)
    monkeypatch.setattr(egress_routes, "get_database", lambda: conn)
    yield conn
    await conn.disconnect()


@pytest.mark.asyncio
@pytest.mark.parametrize("n, limit", [(3000, 0.18), (8000, 0.47)])
async def test_git_add_of_many_paths_is_evaluated_in_time(db, n, limit):
    http = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(terminal_manager=None)),
                           headers={}, url=SimpleNamespace(port=8741))
    paths = " ".join(f"src/pkg/mod_{i}.py" for i in range(n))

    async def call(k):
        # The whole evaluation (compute, commit, sequence-rule note), without the route deadline.
        return await egress_routes._evaluate_full(egress_routes.EvaluateRequest(
            tool_name="Bash", tool_input={"command": f"git add {paths} z{k}"}, runtime_kind="claude-code",
            session_id="sess-speed-0001", cwd=CWD), http, egress_routes._Deadline())

    await call(-1)
    best, actions = 9e9, []
    for k in range(3):
        t = time.perf_counter()
        out = await call(k)
        best = min(best, time.perf_counter() - t)
        actions.append(out["action"])
    # Best of three: the action decision has its own 200 ms deadline, which
    # 8,000 paths come close to on a busy machine.
    assert "allow" in actions, actions
    assert best < limit, round(best, 3)
