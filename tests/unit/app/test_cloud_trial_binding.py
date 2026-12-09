"""The trial poll accepts only the device code the confirmed trial start
obtained, while it is still valid."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from securevector.app.server.routes import cloud_settings as cs


@pytest.fixture
def trial(monkeypatch):
    clock = {"t": 1000.0}
    polled = []
    monkeypatch.setattr(cs, "_trial_now", lambda: clock["t"])
    cs._forget_trial()

    async def grant(app_version=None):
        return SimpleNamespace(device_code="dc-issued", user_code="ABCD", verification_uri="https://x",
                               verification_uri_complete="https://x/c", interval=5, expires_in=3600)

    async def poll(code):
        polled.append(code)
        return SimpleNamespace(status="pending")

    monkeypatch.setattr(cs, "request_device_code", grant)
    monkeypatch.setattr(cs, "poll_trial_token", poll)
    yield SimpleNamespace(clock=clock, polled=polled)
    cs._forget_trial()


def _poll(code):
    return asyncio.run(cs.poll_cloud_trial(cs.TrialPollRequest(device_code=code)))


def test_poll_with_the_issued_code_works(trial):
    asyncio.run(cs.start_cloud_trial())
    assert _poll("dc-issued").status == "pending"
    assert trial.polled == ["dc-issued"]


def test_poll_with_another_code_is_refused(trial):
    asyncio.run(cs.start_cloud_trial())
    with pytest.raises(HTTPException) as exc:
        _poll("dc-other")
    assert exc.value.status_code == 403
    assert trial.polled == []


def test_poll_without_a_started_trial_is_refused(trial):
    with pytest.raises(HTTPException) as exc:
        _poll("dc-issued")
    assert exc.value.status_code == 403
    assert trial.polled == []


def test_poll_after_the_trial_expired_is_refused(trial):
    asyncio.run(cs.start_cloud_trial())
    trial.clock["t"] += 15 * 60 + 1     # 15 minutes is shorter than the code's 3600 s
    with pytest.raises(HTTPException) as exc:
        _poll("dc-issued")
    assert exc.value.status_code == 403
    assert trial.polled == []


def test_a_short_lived_code_expires_with_its_own_lifetime(trial, monkeypatch):
    async def grant(app_version=None):
        return SimpleNamespace(device_code="dc-short", user_code="ABCD", verification_uri="https://x",
                               verification_uri_complete="https://x/c", interval=5, expires_in=60)

    monkeypatch.setattr(cs, "request_device_code", grant)
    asyncio.run(cs.start_cloud_trial())
    trial.clock["t"] += 61
    with pytest.raises(HTTPException):
        _poll("dc-short")


def test_a_new_start_replaces_the_remembered_code(trial, monkeypatch):
    asyncio.run(cs.start_cloud_trial())

    async def grant(app_version=None):
        return SimpleNamespace(device_code="dc-second", user_code="EFGH", verification_uri="https://x",
                               verification_uri_complete="https://x/c", interval=5, expires_in=3600)

    monkeypatch.setattr(cs, "request_device_code", grant)
    asyncio.run(cs.start_cloud_trial())
    with pytest.raises(HTTPException):
        _poll("dc-issued")
    assert _poll("dc-second").status == "pending"
