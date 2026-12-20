"""Conversation-history guard (OWASP LLM01 / LLM10, agentic ASI06).

`history` is supplied by the caller, so it is untrusted: a caller can invent assistant turns or alter
earlier ones. The gateway already stores every exchange, so each (user, assistant) pair must match one it
actually served to this user in protected mode. The server's record decides, not the caller's copy.
"""
from __future__ import annotations

from .. import db
from ..config import get_settings

STORED_PROMPT_CHARS = 20000  # Assistant._persist truncates the stored prompt to this length

Pair = tuple[str, str]


class InvalidHistory(ValueError):
    pass


def parse(history: list) -> list[Pair]:
    """Accept only alternating user/assistant turns with plain-text content and no extra keys."""
    for i, m in enumerate(history):
        if not isinstance(m, dict) or set(m) != {"role", "content"}:
            raise InvalidHistory(f"turn {i} must have exactly the keys 'role' and 'content'")
        expected = "assistant" if i % 2 else "user"
        if m["role"] != expected:
            raise InvalidHistory(f"turn {i} must have role '{expected}'")
        if not isinstance(m["content"], str):
            raise InvalidHistory(f"turn {i} content must be plain text")
    if len(history) % 2:
        raise InvalidHistory("the last user turn has no assistant reply")
    return [(history[i]["content"], history[i + 1]["content"]) for i in range(0, len(history), 2)]


def recent(pairs: list[Pair]) -> list[Pair]:
    """Keep the newest exchanges that fit the message and character limits."""
    cfg = get_settings().limits
    kept: list[Pair] = []
    chars = 0
    for user, reply in reversed(pairs):
        chars += len(user) + len(reply)
        if 2 * (len(kept) + 1) > cfg["max_history_messages"] or chars > cfg["max_history_chars"]:
            break
        kept.append((user, reply))
    return kept[::-1]


def lookup(user_id: str, pair: Pair) -> str:
    """'served' | 'blocked' | 'unknown', according to the stored protected-mode exchanges of this user."""
    user, reply = pair
    rows = db.query(
        "SELECT MIN(blocked) AS blocked FROM requests WHERE user_id=? AND mode='protected' AND prompt=? AND response=?",
        (user_id, user[:STORED_PROMPT_CHARS], reply),
    )
    if rows[0]["blocked"] is None:
        return "unknown"
    # A truncated prompt cannot be verified in full, and an empty reply is not a valid model message.
    if rows[0]["blocked"] or len(user) > STORED_PROMPT_CHARS or not reply.strip():
        return "blocked"
    return "served"
