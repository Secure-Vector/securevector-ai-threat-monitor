"""One running app per data folder.

- The app takes an OS-level lock on ``app.lock`` in the data folder when it
  serves the API (web, desktop window, web with the LLM proxy) and holds it
  for the life of the process. The file records pid, port and start time.
- A second start exits non-zero with one plain line naming the port.
- A file left behind with no live lock is taken over; the lock is released
  when the holder exits.
- The proxy-only companion process (started by the app) takes no lock.
- ``--reset-device-id`` refuses while the app runs; the plugin and proxy
  patch flags run beside it.
"""

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from securevector.app import main
from securevector.app.utils import instance_lock

SRC = str(Path(__file__).resolve().parents[3] / "src")


def _holder(data_dir: Path, port: int = 8800):
    """Another process holding the lock; returns the Popen once it holds it."""
    code = textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {SRC!r})
        from pathlib import Path
        from securevector.app.utils import instance_lock
        instance_lock.acquire({port}, Path({str(data_dir)!r}))
        print("held", flush=True)
        time.sleep(60)
    """)
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    return proc


def _stop(proc):
    proc.kill()
    proc.wait()
    proc.stdout.close()


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir()
    monkeypatch.setattr(instance_lock, "_data_dir", lambda: d)
    yield d
    instance_lock.release()


def test_lock_records_pid_port_and_start(data_dir):
    instance_lock.acquire(8811, data_dir)
    info = json.loads((data_dir / instance_lock.LOCK_FILENAME).read_text())
    assert info["port"] == 8811 and info["pid"] > 0 and info["started"]


def test_second_holder_is_refused_with_the_port(data_dir):
    proc = _holder(data_dir, 8800)
    try:
        with pytest.raises(instance_lock.AlreadyRunning) as e:
            instance_lock.acquire(8900, data_dir)
        assert e.value.port == 8800
        assert instance_lock.holder(data_dir)["port"] == 8800
    finally:
        _stop(proc)


def test_lock_is_released_when_the_holder_exits(data_dir):
    proc = _holder(data_dir, 8800)
    _stop(proc)
    assert instance_lock.holder(data_dir) is None
    instance_lock.acquire(8812, data_dir)
    assert json.loads((data_dir / instance_lock.LOCK_FILENAME).read_text())["port"] == 8812


def test_a_stale_file_is_taken_over(data_dir):
    (data_dir / instance_lock.LOCK_FILENAME).write_text(json.dumps({"pid": 999999, "port": 8000, "started": "x"}))
    assert instance_lock.holder(data_dir) is None
    instance_lock.acquire(8813, data_dir)
    assert json.loads((data_dir / instance_lock.LOCK_FILENAME).read_text())["port"] == 8813


@pytest.mark.skipif(sys.platform == "win32", reason="directory lock is POSIX only")
def test_deleting_the_lock_file_does_not_let_a_second_start_in(data_dir):
    proc = _holder(data_dir, 8800)
    try:
        (data_dir / instance_lock.LOCK_FILENAME).unlink()
        with pytest.raises(instance_lock.AlreadyRunning):
            instance_lock.acquire(8901, data_dir)
        (data_dir / instance_lock.LOCK_FILENAME).write_text("{}")
        with pytest.raises(instance_lock.AlreadyRunning):
            instance_lock.acquire(8902, data_dir)
    finally:
        _stop(proc)


def test_locks_are_kept_per_data_folder(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    try:
        instance_lock.acquire(1, a)
        instance_lock.acquire(2, b)
        assert json.loads((a / instance_lock.LOCK_FILENAME).read_text())["port"] == 1
        assert json.loads((b / instance_lock.LOCK_FILENAME).read_text())["port"] == 2
    finally:
        instance_lock.release_all()


def test_the_server_startup_takes_the_lock(data_dir):
    from fastapi.testclient import TestClient

    from securevector.app.server.app import create_app

    proc = _holder(data_dir, 8800)
    try:
        with pytest.raises(SystemExit):        # the one plain line (see the lifespan-off test)
            with TestClient(create_app()):
                pass
    finally:
        _stop(proc)


def test_a_server_started_directly_holds_the_lock_while_it_runs(data_dir):
    from fastapi.testclient import TestClient

    from securevector.app.server.app import create_app

    with TestClient(create_app()):
        assert (data_dir / instance_lock.LOCK_FILENAME).exists()
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {SRC!r})
            from pathlib import Path
            from securevector.app.utils import instance_lock
            try:
                instance_lock.acquire(1, Path({str(data_dir)!r}))
                print("got")
            except instance_lock.AlreadyRunning:
                print("refused")
        """)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip()
        assert out == "refused"
    # Released when the server stops.
    assert instance_lock.holder(data_dir) is None


def test_creating_the_app_takes_the_lock_even_with_lifespan_off(data_dir, capsys):
    # Refused with the one plain line a second start prints, not a traceback.
    from securevector.app.server.app import create_app

    proc = _holder(data_dir, 8800)
    try:
        with pytest.raises(SystemExit) as e:
            create_app()
        assert e.value.code == 1
        assert "SecureVector is already running on port 8800." in capsys.readouterr().err
    finally:
        _stop(proc)


def test_cli_commands_that_open_the_database_run_beside_the_app(data_dir, monkeypatch, capsys):
    import asyncio

    from securevector.app.database.connection import DatabaseConnection

    proc = _holder(data_dir, 8800)
    try:
        # A thin client or maintenance command opens the database directly.
        db = DatabaseConnection(data_dir / "beside.db")
        asyncio.run(db.connect())
        asyncio.run(db.disconnect())
        # scan-skill runs in process beside the app.
        skill = data_dir / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# demo\n")
        monkeypatch.setattr(sys, "argv", ["securevector-app", "scan-skill", str(skill)])
        try:
            main.main()
        except SystemExit as e:
            assert e.code in (0, 1, None)
        assert "already running" not in capsys.readouterr().out
    finally:
        _stop(proc)


# --- every mode that serves the API -------------------------------------------------


@pytest.fixture
def started(monkeypatch):
    calls = []
    for name in ("run_web", "run_desktop", "run_web_with_llm_proxy", "run_llm_proxy"):
        monkeypatch.setattr(main, name, lambda *a, _n=name, **k: calls.append(_n))
    monkeypatch.setattr(main, "check_app_dependencies", lambda: None)
    import securevector.app.desktop_shell as ds
    monkeypatch.setattr(ds, "activate_running_instance", lambda *a, **k: False)
    return calls


@pytest.mark.parametrize("argv", [
    ["--web", "--port", "8931"],
    ["--port", "8931"],
    ["--proxy", "--web", "--port", "8931"],
])
def test_a_second_start_is_refused_in_each_mode(data_dir, started, monkeypatch, capsys, argv):
    proc = _holder(data_dir, 8800)
    try:
        monkeypatch.setattr(sys, "argv", ["securevector-app"] + argv)
        with pytest.raises(SystemExit) as e:
            main.main()
        assert e.value.code == 1
        assert "SecureVector is already running on port 8800." in capsys.readouterr().out
        assert started == []
    finally:
        _stop(proc)


def test_proxy_only_companion_takes_no_lock(data_dir, started, monkeypatch):
    proc = _holder(data_dir, 8800)
    try:
        monkeypatch.setattr(sys, "argv", ["securevector-app", "--proxy", "--port", "8800"])
        main.main()
        assert started == ["run_llm_proxy"]
    finally:
        _stop(proc)


def test_reset_device_id_refuses_while_the_app_runs(data_dir, monkeypatch, capsys):
    from securevector.app.server.routes import device_admin

    called = []
    monkeypatch.setattr(device_admin, "reset_device_identity", lambda: called.append(1) or ("x", False))
    proc = _holder(data_dir, 8800)
    try:
        monkeypatch.setattr(sys, "argv", ["securevector-app", "--reset-device-id"])
        with pytest.raises(SystemExit) as e:
            main.main()
        assert e.value.code == 1
        assert "SecureVector is running on port 8800. Stop it, then run this again." in capsys.readouterr().err
        assert called == []
    finally:
        _stop(proc)


def test_plugin_flags_run_beside_the_app(data_dir, monkeypatch):
    ran = []
    monkeypatch.setattr(main, "_handle_plugin_command", lambda args: ran.append("plugin"))
    monkeypatch.setattr(main, "_handle_update_plugins", lambda: ran.append("update") or 0)
    proc = _holder(data_dir, 8800)
    try:
        monkeypatch.setattr(sys, "argv", ["securevector-app", "--install-plugin", "claude-code"])
        main.main()
        monkeypatch.setattr(sys, "argv", ["securevector-app", "--update-plugins"])
        with pytest.raises(SystemExit):
            main.main()
        assert ran == ["plugin", "update"]
    finally:
        _stop(proc)
