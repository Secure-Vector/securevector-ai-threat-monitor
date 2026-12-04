"""Action decision latency target: p95 at or under 100 ms, in process.

Uses the same in-process harness as ``tests/quality/report.py`` (the real app,
the Claude Code hook path) and the same percentile. Actions are timed as an
external (plain terminal) session and as an app-launched session. Best of
three runs per session kind, so one noisy run on a loaded machine does not
fail the target. Only the tune split is timed; held-out cases stay unread here.
"""

from __future__ import annotations

import pytest

from tests.quality import harness
from tests.quality.report import _percentile

P95_TARGET_MS = 100.0
RUNS = 3


@pytest.fixture(scope="module", autouse=True)
def _close_pipeline():
    yield
    harness.close()


@pytest.fixture(scope="module")
def tune_actions():
    cases = harness.load_cases(kind="action", split="tune")
    assert len(cases) >= 50, "too few tune actions to time"
    return cases


@pytest.mark.quality
@pytest.mark.parametrize("session", ["external", "app"])
def test_action_decision_p95_is_at_or_under_100ms(tune_actions, session):
    # Warm the pipeline (imports, first DB connection) outside the timed runs.
    harness.run_all(tune_actions[:5], session=session)
    p95s = []
    for _ in range(RUNS):
        res = harness.run_all(tune_actions, session=session)
        p95s.append(_percentile([r["ms"] for r in res], 0.95))
    best = min(p95s)
    assert best <= P95_TARGET_MS, (
        f"action decision p95 ({session} session) best of {RUNS}: {best:.1f} ms "
        f"> {P95_TARGET_MS:.0f} ms; runs: {[round(p, 1) for p in p95s]}"
    )
