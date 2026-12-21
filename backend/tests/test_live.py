"""Opt-in checks against real public sources: NW_LIVE_TESTS=1 pytest -m live"""

import os

import pytest

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("NW_LIVE_TESTS") != "1", reason="set NW_LIVE_TESTS=1"),
]


def test_live_integrations():
    from scripts.live_check import run_checks

    results = run_checks()
    working = [name for name, result in results.items() if result["ok"]]
    assert len(working) >= 3, results
