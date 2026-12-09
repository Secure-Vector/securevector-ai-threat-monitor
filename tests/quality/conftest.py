"""The quality sets and the decision latency check score with the Guardian
model, which is installed only on Python 3.10 and later. On an older Python
they are skipped; on 3.10+ a missing model still fails them loudly."""

import sys

import pytest

_NEEDS_GUARDIAN = ("test_quality_sets.py", "test_decision_latency.py")


def _guardian_installed() -> bool:
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - Python 3.8 and older
        return False
    try:
        version("securevector-guardian-model")
    except PackageNotFoundError:
        return False
    return True


def pytest_collection_modifyitems(config, items):
    if sys.version_info >= (3, 10) or _guardian_installed():
        return
    skip = pytest.mark.skip(reason="the Guardian model needs Python 3.10 or later")
    for item in items:
        if item.fspath.basename in _NEEDS_GUARDIAN:
            item.add_marker(skip)
