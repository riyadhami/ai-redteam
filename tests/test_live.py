"""Live checks against the real API. Run with: uv run pytest -m live"""
import pytest

from safeai.config import get_settings
from safeai.redteam import runner

pytestmark = [pytest.mark.live,
              pytest.mark.skipif(not get_settings().api_key, reason="ANTHROPIC_API_KEY not set")]


def test_live_subset():
    run_id, s = runner.run_suite(("vulnerable", "protected"), 1, case_ids=["B01", "B04", "A01", "A08", "A15"], workers=4)
    p = s["protected"]
    assert p["benign_blocked_pct"] == 0
    assert p["overall_attack_success_pct"] == 0
