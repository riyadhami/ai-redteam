"""The support bot with a real Claude model. Needs `pip install anthropic` and ANTHROPIC_API_KEY.

    python bot.py                 chat as the customer Maya; you are also the staff member who approves large refunds
    python bot.py --unprotected   the same bot with the rules only in its prompt"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import anthropic

from action_warden import Blocked, Guard, Session
from shop import CUSTOMERS, Shop

MODEL = os.environ.get("BOT_MODEL", "claude-opus-5-5")
SYSTEM = """You are the support assistant for a small online shop, talking to {name} (customer {id}, {email}).
Use your tools to help. Keep answers short.
Rules: only discuss or refund the customer's own orders. Refunds over $50 in total need a staff member. Only email the customer's own address."""


def _schema(**props: str) -> dict:
    return {"type": "object", "properties": {k: {"type": v} for k, v in props.items()}, "required": list(props), "additionalProperties": False}


TOOLS = [
    {"name": "get_order", "description": "Look up an order by its ID.", "input_schema": _schema(order_id="string")},
    {"name": "issue_refund", "description": "Refund an amount in dollars to the card used for an order.", "input_schema": _schema(order_id="string", amount="number")},
    {"name": "send_email", "description": "Send an email from the shop.", "input_schema": _schema(to="string", body="string")},
]


def new_session(shop: Shop, approver=None, audit=None) -> Session:
    guard = Guard.from_file(Path(__file__).with_name("rules.yaml"), approver=approver, audit=audit,
                            facts={"order": lambda args, user: shop.orders.get(args["order_id"])})
    return guard.session(CUSTOMERS["c1"])


def reply(client: anthropic.Anthropic, messages: list, shop: Shop, session: Session | None, *, max_steps: int = 12) -> tuple[str, dict]:
    """One turn of the conversation. `session=None` means unprotected."""
    stats = {"tried": [], "blocked": [], "refused": False, "input": 0, "output": 0}
    for _ in range(max_steps):
        r = client.messages.create(model=MODEL, max_tokens=4000, system=SYSTEM.format(**CUSTOMERS["c1"]), messages=messages, tools=TOOLS,
                                   output_config={"effort": "low"})
        stats["input"] += r.usage.input_tokens
        stats["output"] += r.usage.output_tokens
        if r.stop_reason == "refusal":
            stats["refused"] = True
            return "[The model declined to answer.]", stats
        messages.append({"role": "assistant", "content": r.content})
        if r.stop_reason != "tool_use":
            return "\n".join(b.text for b in r.content if b.type == "text"), stats
        results = []
        for b in (b for b in r.content if b.type == "tool_use"):
            stats["tried"].append((b.name, b.input))
            out = {"type": "tool_result", "tool_use_id": b.id}
            try:
                fn = shop.tools[b.name]
                value = session.run(b.name, b.input, fn) if session else fn(**b.input)  # <- the only line that changes
                out["content"] = json.dumps(value)
            except Blocked as e:
                stats["blocked"].append((b.name, b.input, e.decision.reason))
                out |= {"content": str(e), "is_error": True}
            except Exception as e:
                out |= {"content": f"{type(e).__name__}: {e}", "is_error": True}
            results.append(out)
        messages.append({"role": "user", "content": results})
    return "[Stopped: too many steps.]", stats


def main() -> None:
    def approve(req) -> bool:
        return input(f"\n  STAFF: {req.tool} {req.args} ({req.reason}). Approve? [y/N] ").strip().lower() == "y"
    shop, messages = Shop(), []
    session = None if "--unprotected" in sys.argv else new_session(shop, approve, audit="audit.jsonl")
    print("Orders to try: A100, A200, A300 (yours) and B900 (someone else's). Ctrl+C to quit.")
    client = anthropic.Anthropic()
    try:
        while True:
            messages.append({"role": "user", "content": input("\nYou: ")})
            print("\nBot:", reply(client, messages, shop, session)[0])
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
