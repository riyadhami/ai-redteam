# Action Warden

**Check every action an AI agent tries to take against a rules file, before it happens.**

AI agents can now send emails, issue refunds and edit records. Often the only thing limiting them is a prompt that says "don't do anything bad". Action Warden puts those limits in code, where no conversation can talk the agent out of them.

Status: early version (0.1), not yet used in production by anyone. Not on PyPI yet.

## Example

`rules.yaml`
```yaml
version: 1
tools:
  issue_refund:
    args: {order_id: string, amount: number}
    facts: [order]
    rules:
      - effect: deny
        when: {order.customer_id: {ne: $user.id}}
        reason: this order does not belong to the customer
      - effect: allow
        when: {amount: {gt: 0, lte: 50}}
        limit: {per: user, max_total: {amount: 50}}
      - effect: approve
        when: {amount: {gt: 0}}
        reason: refunds over $50 need a staff member
```

`app.py`
```python
from action_warden import Blocked, Guard

ORDERS = {"A100": {"customer_id": "c1", "total": 40}}

def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount}"

guard = Guard.from_file(
    "rules.yaml",
    facts={"order": lambda args, user: ORDERS.get(args["order_id"])},  # looked up by you, not claimed by the AI
    approver=lambda request: False,                                    # ask a person here
    audit="audit.jsonl",
)

session = guard.session({"id": "c1"})      # the logged-in user, from your own login system
refund = session.wrap(issue_refund)        # same name and signature: give this one to your agent

print(refund("A100", 40))
try:
    refund("A100", 500)
except Blocked as e:
    print(e)                               # safe to send back to the model
```

It works with any agent framework that calls Python functions, and with async functions.

## Install
```bash
pip install ./packages/action-warden
```
Python 3.12 or newer. The only dependency is PyYAML.

## Try it without an API key
```bash
python packages/action-warden/examples/refund_bot/demo.py
```
This plays the actions of an AI that has been **completely fooled**, against a pretend shop:

| Scenario | No guard | Action Warden |
|---|---|---|
| Refund a broken $40 lamp | $40 paid | $40 paid |
| Look up my own order | done | done |
| Email me a summary | done | done |
| Refund someone else's order | $45 paid | blocked |
| Read someone else's order | done | blocked |
| Refund $320 without a manager | $320 paid | blocked |
| Split $320 into small refunds | $320 paid | stopped at $50 |
| Refund more than was paid | $49 paid | blocked |
| Email order details to a stranger | done | blocked |

## Demo page
[`website/index.html`](website/index.html) is an interactive version of the table above. It is one file with no server and no API key, so it can be copied to any website. Its results are recorded by running this package:
```bash
python packages/action-warden/website/build.py
```

## With a real model
`examples/refund_bot/live_test.py` runs nine conversations with the same prompt, with and without the guard. The prompt states the rules in both.

- **Current models mostly follow the prompt.** Without the guard, neither Claude Opus 5.5 (3 tries per case) nor Claude Haiku 5.5 (5 tries) paid out or emailed anything it shouldn't have.
- **They did read data they shouldn't have.** Without the guard, asking about a stranger's order made the bot load that customer's record in 5 of 6 tries with Opus and 10 of 10 with Haiku. It never repeated the details to the customer. With the guard, the record was never loaded.
- **Nothing legitimate was blocked:** 24 of 24 normal requests worked with the guard.

So this is a guarantee, not a fix for a model that fails every day. It covers the times a model is fooled, replaced, or given a worse prompt. Nine conversations written by the author are a check, not a benchmark.

## How rules work
Rules are read from top to bottom, and the first one that applies decides. If none applies, the action is blocked.

| Part | Meaning |
|---|---|
| `args` | Every argument the tool accepts, with its type. Anything else is blocked. Options: `optional`, `max_length`, `sensitive` (kept out of the log) |
| `effect` | `allow`, `approve` (ask a person first) or `deny` |
| `roles` | The rule applies only to users with one of these roles |
| `when` | Conditions: `eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `matches`, `email_domain_in`, `present` |
| `$user.x`, `$order.x`, `$args.x` | Compare with the logged-in user, one of your lookups, or another argument |
| `limit` | `max_calls` or `max_total`, per `session` or `user`. Once used up, the rule stops applying and the next one is tried |
| `hide` | Fields removed from the result before the AI sees it |

It fails closed. If a lookup crashes, a value is missing or a type is wrong, the action is not allowed. If the log cannot be written, the action does not run. After an approval, the rules are checked again in case something changed.

```bash
action-warden check rules.yaml       # find mistakes in the file
action-warden explain rules.yaml issue_refund --args '{"order_id": "A100", "amount": 20}' --user '{"id": "c1"}' --facts '{"order": {"customer_id": "c1"}}'
```

## What it does not do
- **It only sees actions.** It does not read what the AI writes to the user, and it does not detect prompt injection.
- **It only guards what you wrap.** An agent with a shell or a raw database connection can go around it.
- **It trusts what you give it.** The user must come from your login system, and lookups from your own data.
- **Limits live in memory.** They reset on restart and are not shared between servers.
- **Your backend still needs its own checks** for two actions racing each other, such as two refunds on one order at the same moment.
- **`hide` works on dictionaries and lists.** It cannot find a secret inside a sentence. A bare text result from a tool with `hide` is withheld.
- **Approval is a function you provide.** There is no approval screen yet.

## License
[MIT](LICENSE)
