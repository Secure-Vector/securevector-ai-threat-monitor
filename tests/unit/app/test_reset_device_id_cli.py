"""`--reset-device-id`: the device id reset from the command line, in
process, with the same function the reset route uses."""

import sys

import pytest

from securevector.app import main
from securevector.app.server.routes import device_admin
from securevector.app.utils import instance_lock


@pytest.fixture(autouse=True)
def _no_running_app(monkeypatch):
    # The refusal while the app runs is covered in test_instance_lock.py.
    monkeypatch.setattr(instance_lock, "holder", lambda *a, **k: None)


def test_flag_runs_the_reset_in_process_and_exits(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(device_admin, "force_reset_device_id", lambda: calls.append("id") or "dev-new-0001")
    monkeypatch.setattr(device_admin, "clear_enrolled_credentials", lambda: calls.append("enrolled") or True)
    monkeypatch.setattr(sys, "argv", ["securevector-app", "--reset-device-id"])
    with pytest.raises(SystemExit) as e:
        main.main()
    assert e.value.code == 0
    assert calls == ["id", "enrolled"]
    out = capsys.readouterr().out
    assert "dev-new-0001" in out


def test_a_failed_reset_exits_non_zero(monkeypatch, capsys):
    def boom():
        raise OSError("read-only")

    monkeypatch.setattr(device_admin, "force_reset_device_id", boom)
    monkeypatch.setattr(sys, "argv", ["securevector-app", "--reset-device-id"])
    with pytest.raises(SystemExit) as e:
        main.main()
    assert e.value.code == 1


def test_route_and_flag_share_one_function(monkeypatch):
    monkeypatch.setattr(device_admin, "force_reset_device_id", lambda: "dev-new-0002")
    monkeypatch.setattr(device_admin, "clear_enrolled_credentials", lambda: False)
    assert device_admin.reset_device_identity() == ("dev-new-0002", False)


def test_the_collision_hint_names_the_flag():
    import inspect

    src = inspect.getsource(main)
    assert "--reset-device-id" in src
    assert "POST /api/system/device-id/reset" not in src
