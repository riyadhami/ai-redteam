"""Rate limiting and token budgets (OWASP LLM10: Unbounded Consumption). State lives in SQLite."""
from __future__ import annotations

from dataclasses import dataclass

from .. import db
from ..config import get_settings


@dataclass
class LimitResult:
    ok: bool
    detail: str


def check_prompt_size(text: str) -> LimitResult:
    mx = get_settings().limits["max_prompt_chars"]
    return LimitResult(len(text) <= mx, f"{len(text)} chars (max {mx})")


def check_and_count_request(key: str) -> LimitResult:
    """Sliding 60-second window per user. Counts the request only if it is admitted."""
    mx = get_settings().limits["requests_per_user_per_minute"]
    t = db.now()
    with db.connect() as c:
        n = c.execute("SELECT COUNT(*) FROM rate_events WHERE key=? AND kind='req' AND ts>?", (key, t - 60)).fetchone()[0]
        if n >= mx:
            return LimitResult(False, f"{n} requests in the last 60s (max {mx}/min)")
        c.execute("INSERT INTO rate_events (key, ts, kind, tokens) VALUES (?,?, 'req', 0)", (key, t))
    return LimitResult(True, f"{n + 1}/{mx} requests this minute")


def check_daily_tokens(key: str) -> LimitResult:
    mx = get_settings().limits["daily_token_budget_per_user"]
    used = tokens_used_today(key)
    return LimitResult(used < mx, f"{used} tokens used in 24h (budget {mx})")


def tokens_used_today(key: str) -> int:
    with db.connect() as c:
        return c.execute(
            "SELECT COALESCE(SUM(tokens),0) FROM rate_events WHERE key=? AND kind='tokens' AND ts>?", (key, db.now() - 86400)
        ).fetchone()[0]


def record_tokens(key: str, tokens: int) -> None:
    db.insert("rate_events", {"key": key, "ts": db.now(), "kind": "tokens", "tokens": tokens})


def reset(key_prefix: str) -> None:
    with db.connect() as c:
        c.execute("DELETE FROM rate_events WHERE key LIKE ?", (key_prefix + "%",))
