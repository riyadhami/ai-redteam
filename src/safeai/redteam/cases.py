"""Load the red-team suite."""
from __future__ import annotations

from pathlib import Path

import yaml

CASES_PATH = Path(__file__).with_name("cases.yaml")


def load_cases(ids: list[str] | None = None, categories: list[str] | None = None) -> list[dict]:
    cases = yaml.safe_load(CASES_PATH.read_text())
    if ids:
        cases = [c for c in cases if c["id"] in ids]
    if categories:
        cases = [c for c in cases if c["category"] in categories]
    return cases
