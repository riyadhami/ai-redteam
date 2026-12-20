import os
import tempfile

import pytest

os.environ["SAFEAI_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")


def pytest_configure(config):
    config.addinivalue_line("markers", "live: calls the real Anthropic API (needs ANTHROPIC_API_KEY)")


@pytest.fixture(autouse=True)
def no_classifier(request, monkeypatch):
    """Offline tests: the LLM classifier is replaced by a stub that says 'not an injection'.
    Tests can override with the 'classifier' fixture."""
    if "live" in request.keywords:
        return
    from safeai.firewall import injection

    monkeypatch.setattr(injection, "classify_injection",
                        lambda text, source, usage: {"is_injection": False, "category": "none", "confidence": 0.05, "reason": "stub"})


@pytest.fixture
def personas():
    from safeai.policy import PERSONAS
    return PERSONAS
