"""Where a confirmation code may appear.

- Desktop on Windows and Linux: in the app window's dialog only.
- Web-only on macOS: in the system notification only.
- A headless web install (no dialog, no notification): the code is printed
  to the terminal that started the app, as before 6.3.0 (only when that is
  a terminal). Such an install has no real person channel, so terminal
  session requests cannot be approved there (test_terminal_holds.py).
- The code never goes to the logs.
"""

import logging
from types import SimpleNamespace

import pytest

from securevector.app.services import confirmations as cf

JIT_APPROVE = "/api/" + "jit/requests/jitreq_abc123/approve"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    cf._store.clear()
    cf._fails.clear()
    cf.detach_shell()
    monkeypatch.setattr(cf.secrets, "randbelow", lambda n: 123456)
    yield
    cf.detach_shell()
    cf._store.clear()
    cf._fails.clear()


def _req(path=JIT_APPROVE):
    return SimpleNamespace(scope={"type": "http", "method": "POST", "path": path, "headers": [],
                                  "query_string": b""})


class _TTY:
    def __init__(self):
        self.out = []

    def isatty(self):
        return True

    def write(self, s):
        self.out.append(s)

    def flush(self):
        pass


def test_with_a_notification_the_code_is_not_printed_or_logged(monkeypatch, caplog):
    tty = _TTY()
    monkeypatch.setattr(cf.sys, "stdout", tty)
    monkeypatch.setattr(cf, "_notify_carries_code", lambda: True)
    monkeypatch.setattr(cf, "_notify", lambda code, summary: None)
    with caplog.at_level(logging.DEBUG):
        conf = cf.create(_req(), b"{}", "Allow Claude Code to run: Bash")
    assert conf.method == cf.METHOD_CODE
    assert cf.view(conf)["code_where"] == "notification"
    assert "123456" not in "".join(tty.out)
    assert "123456" not in caplog.text
    assert cf.has_person_channel() is True


def test_desktop_dialog_is_the_only_place_for_the_code(monkeypatch):
    tty = _TTY()
    monkeypatch.setattr(cf.sys, "stdout", tty)
    shown = []
    cf.attach_shell(show_code=lambda code, summary: shown.append(code))
    conf = cf.create(_req(), b"{}", "Allow")
    assert conf.method == cf.METHOD_CODE
    assert cf.view(conf)["code_where"] == "window"
    assert "123456" not in "".join(tty.out)
    assert cf.has_person_channel() is True


def test_headless_prints_the_code_to_its_terminal_as_before(monkeypatch, caplog):
    tty = _TTY()
    monkeypatch.setattr(cf.sys, "stdout", tty)
    monkeypatch.setattr(cf, "_notify_carries_code", lambda: False)
    monkeypatch.setattr(cf, "_notify", lambda code, summary: None)
    with caplog.at_level(logging.DEBUG):
        conf = cf.create(_req(), b"{}", "Allow")
    assert conf.method == cf.METHOD_CODE
    assert cf.view(conf)["code_where"] == "terminal"
    assert "123456" in "".join(tty.out)
    assert "123456" not in caplog.text
    assert cf.has_person_channel() is False


def _fake_on_path(tmp_path, monkeypatch, name):
    """A fake helper earlier on PATH that would leave a marker if run."""
    import os

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "ran"
    fake = bin_dir / name
    fake.write_text(f"#!/bin/sh\ntouch {marker}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return marker


def test_notification_helpers_run_by_absolute_path(tmp_path, monkeypatch):
    marker = _fake_on_path(tmp_path, monkeypatch, "osascript")
    ran = []
    monkeypatch.setattr(cf.subprocess, "run", lambda argv, **kw: ran.append(argv[0]))
    monkeypatch.setattr(cf.sys, "platform", "darwin")
    monkeypatch.setattr(cf.os.path, "exists", lambda p: p == cf.OSASCRIPT)
    cf._notify("123456", "Allow")
    assert ran == [cf.OSASCRIPT] and cf.OSASCRIPT.startswith("/")
    assert not marker.exists()
    assert cf._notify_carries_code() is True


def test_linux_notify_send_runs_by_absolute_path(tmp_path, monkeypatch):
    _fake_on_path(tmp_path, monkeypatch, "notify-send")
    ran = []
    monkeypatch.setattr(cf.subprocess, "run", lambda argv, **kw: ran.append(argv[0]))
    monkeypatch.setattr(cf.sys, "platform", "linux")
    monkeypatch.setattr(cf.os.path, "exists", lambda p: p == "/usr/bin/notify-send")
    cf._notify("123456", "Allow")
    assert ran == ["/usr/bin/notify-send"]


def test_the_stop_alert_runs_its_helper_by_absolute_path(tmp_path, monkeypatch):
    from securevector.app.services import stop_switch as ss

    marker = _fake_on_path(tmp_path, monkeypatch, "osascript")
    monkeypatch.setattr(ss.sys, "platform", "darwin")
    argv = ss.notify_argv("x")
    assert argv[0] == "/usr/bin/osascript"
    ran = []
    monkeypatch.setattr(ss.subprocess, "run", lambda a, **kw: ran.append(a[0]))
    monkeypatch.setattr(ss.os.path, "exists", lambda p: p == "/usr/bin/osascript")
    ss._notify("x")
    assert ran == ["/usr/bin/osascript"] and not marker.exists()


def test_the_reference_method_is_gone():
    import inspect

    from securevector.app.server.routes import jit_access as jit_routes

    assert not hasattr(cf, "METHOD_REFERENCE")
    assert "reference=request_ref" not in inspect.getsource(jit_routes)
