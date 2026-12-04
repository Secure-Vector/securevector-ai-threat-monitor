"""The caller check runs lsof and ps from fixed system folders, never from
PATH, so a program earlier on PATH cannot answer for them."""

import os
import sys

import pytest

from securevector.app.services import agent_callers, decisions
from securevector.app.utils import system_tools


def _fake_on_path(tmp_path, monkeypatch, *names):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in names:
        fake = bin_dir / name
        fake.write_text(f"#!/bin/sh\ntouch {tmp_path}/ran-{name}\necho 1\n")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return bin_dir


def test_lookup_uses_only_system_folders(tmp_path, monkeypatch):
    _fake_on_path(tmp_path, monkeypatch, "ps", "lsof")
    for name in ("ps", "lsof"):
        found = system_tools.system_tool(name)
        assert found is None or os.path.dirname(found) in system_tools.SYSTEM_DIRS
    assert system_tools.system_tool("no-such-tool-here") is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX tools")
def test_the_real_ps_is_found():
    assert system_tools.system_tool("ps") in ("/bin/ps", "/usr/bin/ps")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX tools")
def test_caller_check_never_runs_a_fake_on_path(tmp_path, monkeypatch):
    _fake_on_path(tmp_path, monkeypatch, "ps", "lsof")
    ran = []
    real_run, real_popen = decisions.subprocess.run, agent_callers.subprocess.Popen

    def run(argv, **kw):
        ran.append(argv[0])
        return real_run(argv, **kw)

    def popen(argv, **kw):
        ran.append(argv[0])
        return real_popen(argv, **kw)

    monkeypatch.setattr(decisions.subprocess, "run", run)
    monkeypatch.setattr(agent_callers.subprocess, "Popen", popen)
    decisions._lsof_peer_pids("127.0.0.1", 1)
    if sys.platform != "win32":
        decisions._ppid_map()
    if sys.platform == "darwin":
        agent_callers._ps_snapshot()
    assert ran and all(os.path.isabs(x) and not x.startswith(str(tmp_path)) for x in ran), ran
    assert not list(tmp_path.glob("ran-*"))
