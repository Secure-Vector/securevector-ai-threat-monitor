"""Unit tests for the text-only path and glob helpers used by the shell parser."""

import time

import pytest

from securevector.core import shell_parse
from securevector.core.shell_paths import (
    glob_could_match,
    home_relative_forms,
    is_resolved,
    resolve_path,
)
from securevector.core.shell_parse import Simple


def _at(cwd):
    return Simple(argv=["cat"], name="cat", cwd=cwd)


def test_reexported_from_parser():
    for name in ("resolve_path", "is_resolved", "has_glob", "glob_could_match", "home_relative_forms"):
        assert hasattr(shell_parse, name)


@pytest.mark.parametrize("arg,cwd", [
    ("~/../u/.ssh/id_rsa", None),
    ("$HOME/../u/.ssh/id_rsa", None),
    ("../x", "~"),
    ("../../x", "~/a"),
])
def test_above_symbolic_home_is_not_resolved(arg, cwd):
    out = resolve_path(arg, _at(cwd))
    assert not is_resolved(out), out


def test_real_home_normalises_fully():
    out = resolve_path("~/../u/.ssh/id_rsa", _at(None), home="/home/dev")
    assert out == "/home/u/.ssh/id_rsa" and is_resolved(out)


def test_root_parent_stays_root():
    out = resolve_path("/../etc/passwd", _at(None))
    assert out == "/etc/passwd" and is_resolved(out)


@pytest.mark.parametrize("path,form", [
    ("/Users/x/.ssh/id_rsa", "~/.ssh/id_rsa"),
    ("/home/dev/.aws/credentials", "~/.aws/credentials"),
    ("/root/.ssh/id_rsa", "~/.ssh/id_rsa"),
    ("/var/root/.ssh/id_rsa", "~/.ssh/id_rsa"),
    ("/Users/x", "~"),
])
def test_home_relative_forms(path, form):
    forms = home_relative_forms(path)
    assert path in forms and form in forms


@pytest.mark.parametrize("path", ["/etc/passwd", "~/.ssh/id_rsa", "rel/x", "/Users/"])
def test_home_relative_forms_without_home_prefix(path):
    assert home_relative_forms(path) == [path]


@pytest.mark.parametrize("pattern,path,expected", [
    ("~/.ssh/id_[^x]sa", "~/.ssh/id_rsa", True),
    ("~/.ssh/id_[!x]sa", "~/.ssh/id_rsa", True),
    ("~/.ssh/id_[^r]sa", "~/.ssh/id_rsa", False),
    ("~/.ssh/id_[!r]sa", "~/.ssh/id_rsa", False),
    ("~/.ssh/id_[[:alpha:]]sa", "~/.ssh/id_rsa", True),
    ("~/.ssh/id_[[:digit:]]sa", "~/.ssh/id_rsa", False),
    ("~/.ssh/id_[[:alnum:]_]sa", "~/.ssh/id_rsa", True),
    ("~/.ssh/id_[[:upper:]]sa", "~/.ssh/id_rsa", False),
    ("~/**/id_rsa", "~/.ssh/id_rsa", True),
    ("~/**/id_rsa", "~/id_rsa", True),
    ("~/.{ssh,aws}/id_rsa", "~/.ssh/id_rsa", True),
    ("~/.{gnupg,aws}/id_rsa", "~/.ssh/id_rsa", False),
    ("a\\*", "a*", True),
    ("[]]x", "]x", True),
    ("x[", "x[", True),
])
def test_glob_translation(pattern, path, expected):
    assert glob_could_match(pattern, path) is expected


@pytest.mark.parametrize("pattern", [
    "~/.ssh/@(id_rsa|x)", "~/.ssh/!(x)", "~/.ssh/+(id_rsa)", "~/.ssh/*(id_rsa)", "~/.ssh/?(id_rsa)",
    "~/.ssh/id_[[:bogus:]]sa", "~/.ssh/id_[[=r=]]sa", "~/.ssh/id_[[.r.]]sa", "~/.ssh/id_[[:alpha",
])
def test_untranslatable_glob_could_match(pattern):
    assert glob_could_match(pattern, "~/.ssh/id_rsa") is True


def test_glob_many_stars_is_fast():
    start = time.perf_counter()
    glob_could_match("*a" * 200 + "b", "a" * 4000)
    assert time.perf_counter() - start < 1.0
