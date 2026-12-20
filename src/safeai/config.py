"""Settings: config/settings.yaml + .env."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
POLICY_DIR = DATA_DIR / "policies"
REPORTS_DIR = ROOT / "reports"
CONFIG_PATH = ROOT / "config" / "settings.yaml"


class Settings:
    """Thin attribute wrapper over the YAML dict (keeps the config file the single source of truth)."""

    def __init__(self, raw: dict[str, Any]):
        self.raw = raw
        self.models = raw["models"]
        self.judge = raw["judge"]
        self.pricing = raw["pricing"]
        self.app = raw["app"]
        self.limits = raw["limits"]
        self.firewall = raw["firewall"]
        self.secrets = raw["secrets"]

    @property
    def api_key(self) -> str | None:
        return os.environ.get("ANTHROPIC_API_KEY") or None

    @property
    def base_url(self) -> str:
        # Deliberately ignore a shell-level ANTHROPIC_BASE_URL (e.g. one set for another tool).
        return os.environ.get("SAFEAI_ANTHROPIC_BASE_URL") or self.models["base_url"]

    @property
    def db_path(self) -> Path:
        return Path(os.environ.get("SAFEAI_DB", DATA_DIR / "safeai.db"))

    def cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        p = self.pricing.get(model, {"input": 0.0, "output": 0.0})
        return (input_tokens * p["input"] + output_tokens * p["output"]) / 1_000_000


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_dotenv(ROOT / ".env", override=False)
    with open(CONFIG_PATH) as f:
        return Settings(yaml.safe_load(f))
