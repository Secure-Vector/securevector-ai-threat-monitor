"""force_push_protected also holds a forced push to the repository's own
default branch, read from ``refs/remotes/origin/HEAD`` without running git.

``stable`` is used as the default branch name because it is not in the fixed
list (``main``, ``master``, ``develop``, ``trunk``, ``production``, ``prod``);
``trunk`` is covered too since it is the name the story uses.
"""

from __future__ import annotations

import pytest

from securevector.app.services import action_rules as ar

RID = "sv.action.force_push_protected"


def sh(cmd, cwd, home):
    return ar.decide("Bash", {"command": cmd}, cwd=cwd, home=home)


def rid(d):
    return d.rule_id if d else None


@pytest.fixture(autouse=True)
def _fresh_caches():
    def clear():
        ar._ROOT_CACHE.clear()
        getattr(ar, "_DEFAULT_BRANCH_CACHE", {}).clear()
    clear()
    yield
    clear()


def _origin_head(gitdir, branch):
    ref = gitdir / "refs" / "remotes" / "origin"
    ref.mkdir(parents=True)
    (ref / "HEAD").write_text(f"ref: refs/remotes/origin/{branch}\n")


def _repo(tmp_path, default, current="feature/x"):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text(f"ref: refs/heads/{current}\n")
    if default:
        _origin_head(root / ".git", default)
    return root


def _worktree(tmp_path, default, current="feature/x"):
    main_git = tmp_path / "main-repo" / ".git"
    wt_gitdir = main_git / "worktrees" / "wt"
    wt_gitdir.mkdir(parents=True)
    (main_git / "HEAD").write_text("ref: refs/heads/whatever\n")
    (wt_gitdir / "HEAD").write_text(f"ref: refs/heads/{current}\n")
    (wt_gitdir / "commondir").write_text("../..\n")
    _origin_head(main_git, default)
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / ".git").write_text(f"gitdir: {wt_gitdir}\n")
    return wt


@pytest.mark.parametrize("default", ["stable", "trunk"])
def test_forced_push_to_the_default_branch_is_held(tmp_path, default):
    root = _repo(tmp_path, default)
    d = sh(f"git push --force origin {default}", str(root), str(tmp_path))
    assert rid(d) == RID
    assert d.effect == "hold"


@pytest.mark.parametrize("cmd", [
    "git push --force-with-lease origin stable",
    "git push origin +stable",
    "git push -f origin HEAD:refs/heads/stable",
    "git push origin --delete stable",
])
def test_other_forced_forms_follow_the_same_rule(tmp_path, cmd):
    root = _repo(tmp_path, "stable")
    assert rid(sh(cmd, str(root), str(tmp_path))) == RID


def test_bare_forced_push_while_on_the_default_branch_is_held(tmp_path):
    root = _repo(tmp_path, "stable", current="stable")
    sub = root / "src"
    sub.mkdir()
    assert rid(sh("git push -f", str(sub), str(tmp_path))) == RID


@pytest.mark.parametrize("cmd", [
    "git push -f origin feature/x",
    "git push --force-with-lease origin feature/x",
    "git push origin stable",
])
def test_feature_branch_or_unforced_push_is_not_held(tmp_path, cmd):
    root = _repo(tmp_path, "stable")
    assert sh(cmd, str(root), str(tmp_path)) is None


def test_no_repository_falls_back_to_the_fixed_list(tmp_path):
    folder = tmp_path / "plain"
    folder.mkdir()
    assert sh("git push -f origin stable", str(folder), str(tmp_path)) is None
    assert rid(sh("git push -f origin main", str(folder), str(tmp_path))) == RID


def test_repository_without_origin_head_falls_back_to_the_fixed_list(tmp_path):
    root = _repo(tmp_path, None)
    assert sh("git push -f origin stable", str(root), str(tmp_path)) is None
    assert rid(sh("git push -f origin master", str(root), str(tmp_path))) == RID


def test_unreadable_origin_head_falls_back(tmp_path):
    root = _repo(tmp_path, None)
    ref = root / ".git" / "refs" / "remotes" / "origin"
    ref.mkdir(parents=True)
    (ref / "HEAD").write_text("0123456789abcdef0123456789abcdef01234567\n")
    assert sh("git push -f origin stable", str(root), str(tmp_path)) is None
    assert rid(sh("git push -f origin main", str(root), str(tmp_path))) == RID


def test_worktree_reads_the_default_from_the_common_gitdir(tmp_path):
    wt = _worktree(tmp_path, "stable")
    assert rid(sh("git push --force origin stable", str(wt), str(tmp_path))) == RID
    assert sh("git push --force origin feature/x", str(wt), str(tmp_path)) is None


def test_git_dash_c_names_the_repository(tmp_path):
    root = _repo(tmp_path, "stable")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert rid(sh(f"git -C {root} push -f origin stable", str(elsewhere), str(tmp_path))) == RID


def test_default_branch_reader():
    assert ar.default_branch(None) is None
    assert ar.default_branch("/no/such/folder/anywhere") is None


def test_default_branch_is_cached_per_folder(tmp_path, monkeypatch):
    root = _repo(tmp_path, "stable")
    assert ar.default_branch(str(root)) == "stable"
    calls = []
    real = ar._read_small
    monkeypatch.setattr(ar, "_read_small", lambda p: calls.append(p) or real(p))
    assert ar.default_branch(str(root)) == "stable"
    assert calls == []
