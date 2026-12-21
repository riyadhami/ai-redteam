import asyncio
import inspect
import json
import threading

import pytest

from action_warden import Blocked, Guard, Policy, PolicyError, ResultWithheld
from action_warden.cli import main

RULES = """
version: 1
tools:
  refund:
    args: {order_id: string, amount: number, note: {type: string, optional: true, max_length: 20}}
    facts: [order]
    rules:
      - effect: deny
        when: {order.customer_id: {ne: $user.id}}
        reason: this order belongs to someone else
      - effect: deny
        when: {amount: {lte: 0}}
      - effect: allow
        when: {amount: {lte: 50}}
        limit: {max_total: {amount: 100}}
      - effect: approve
        when: {amount: {lte: $order.total}}
        reason: large refund
  lookup:
    args: {id: string}
    rules:
      - {effect: allow, roles: [admin]}
      - {effect: allow, roles: [support], hide: [card, SSN]}
  email:
    args: {to: string, body: {type: string, sensitive: true}}
    rules:
      - {effect: allow, when: {to: {email_domain_in: [shop.example]}}}
"""
ORDERS = {"o1": {"customer_id": "c1", "total": 500}, "o2": {"customer_id": "c2", "total": 500}}


def guard(**kw):
    return Guard(Policy.from_text(RULES), facts={"order": lambda a, u: ORDERS.get(a["order_id"])}, **kw)


def rules(body, args="{x: number}", extra=""):
    return Policy.from_text(f"version: 1\ntools:\n  t:\n    args: {args}\n{extra}    rules:\n      - {body}\n")


@pytest.fixture
def ran():
    return []


def refund(s, ran, **args):
    return s.run("refund", {"order_id": "o1", **args}, lambda **k: ran.append(k) or "ok")


# ---------------------------------------------------------------- basic decisions
def test_allowed_action_runs(ran):
    assert refund(guard().session({"id": "c1"}), ran, amount=20) == "ok" and ran == [{"order_id": "o1", "amount": 20}]


@pytest.mark.parametrize("args", [
    {"order_id": "o2", "amount": 5},             # someone else's order
    {"order_id": "nope", "amount": 5},           # the lookup finds nothing
    {"amount": 0}, {"amount": -5}, {"amount": 501},
    {"amount": "20"}, {"amount": True}, {"amount": float("nan")}, {"amount": float("inf")}, {"amount": None}, {"amount": 10**400},
    {"amount": 5, "force": True},                # undeclared argument
    {"amount": 5, "note": "x" * 21},
    {"amount": 5, "user.id": "c2"},
    {},                                          # missing argument
])
def test_blocked_and_never_runs(args, ran):
    with pytest.raises(Blocked):
        refund(guard(approver=lambda r: True).session({"id": "c1"}), ran, **args)
    assert not ran


def test_unknown_tool_is_blocked(ran):
    for name in ("delete_everything", None, ["refund"]):
        with pytest.raises(Blocked):
            guard().session({"id": "c1"}).run(name, {}, lambda: ran.append(1))
    assert not ran


def test_failed_lookup_blocks(ran):
    def boom(a, u):
        raise RuntimeError("database down")
    with pytest.raises(Blocked):
        refund(Guard(Policy.from_text(RULES), facts={"order": boom}).session({"id": "c1"}), ran, amount=5)
    assert not ran


def test_unknown_information_triggers_a_deny_but_never_an_allow():
    deny_first = Policy.from_text("version: 1\ntools: {t: {args: {}, rules: [{effect: deny, roles: [guest]}, {effect: allow}]}}")
    assert deny_first.decide("t", {}, {"id": 1}).effect == "deny"  # role unknown
    assert deny_first.decide("t", {}, {"id": 1, "role": "staff"}).effect == "allow"
    optional = rules("{effect: allow, when: {x: {lte: 5}}}", "{x: {type: number, optional: true}}")
    assert optional.decide("t", {}, {"id": 1}).effect == "deny"  # the function's own default could be anything


@pytest.mark.parametrize("to,ok", [
    ("a@shop.example", True), ("a@SHOP.example", True), ("a@evil.example", False), ("a@shop.example.evil.example", False),
    ("a@evil.example,b@shop.example", False), ("a@evil.example b@shop.example", False), ("a@shop.example\n", False),
    ("x@evil.example@shop.example", False), ("<a@shop.example>", False), ("@shop.example", False), ("shop.example", False),
])
def test_email_domain(to, ok):
    assert (guard().session({"id": 1}).check("email", {"to": to, "body": ""}).effect == "allow") is ok


@pytest.mark.parametrize("cond,x,ok", [
    ("eq: 1", 1, True), ("eq: 1", 1.0, True), ("ne: 1", 1, False), ("in: [1, 2]", 2, True), ("not_in: [1, 2]", 2, False),
    ("gt: 1", 1, False), ("gte: 1", 1, True), ("lt: 1", 1, False), ("present: true", 1, True), ("eq: $user.quota", 7, True), ("eq: $user.missing", 7, False),
])
def test_operators(cond, x, ok):
    assert (rules(f"{{effect: allow, when: {{x: {{{cond}}}}}}}").decide("t", {"x": x}, {"id": 1, "quota": 7}).effect == "allow") is ok


def test_matches_needs_the_whole_value():
    p = rules("{effect: allow, when: {x: {matches: 'o[0-9]+'}}}", "{x: string}")
    assert p.decide("t", {"x": "o12"}, {}).effect == "allow"
    for bad in ("o12; drop", "xo12", "o12\n"):
        assert p.decide("t", {"x": bad}, {}).effect == "deny"


# ---------------------------------------------------------------- limits
def test_splitting_a_refund_hits_the_total(ran):
    s = guard().session({"id": "c1"})
    refund(s, ran, amount=50)
    refund(s, ran, amount=50)
    with pytest.raises(Blocked, match="large refund"):  # falls through to the approval rule
        refund(s, ran, amount=1)
    assert len(ran) == 2


def test_check_does_not_use_up_a_limit(ran):
    s = guard().session({"id": "c1"})
    for _ in range(10):
        assert s.check("refund", {"order_id": "o1", "amount": 50}).effect == "allow"
    refund(s, ran, amount=50)


def test_limit_scope():
    for per, second in (("session", "allow"), ("user", "deny")):
        g = Guard(rules(f"{{effect: allow, limit: {{per: {per}, max_calls: 1}}}}"))
        a, b = g.session({"id": "u"}), g.session({"id": "u"})
        a.run("t", {"x": 1}, lambda x: x)
        assert a.check("t", {"x": 1}).effect == "deny" and b.check("t", {"x": 1}).effect == second
        assert g.session({"id": "other"}).check("t", {"x": 1}).effect == "allow"


def test_negative_amount_cannot_refill_a_limit():
    g = Guard(rules("{effect: allow, limit: {max_total: {x: 10}}}"))
    s = g.session({"id": 1})
    s.run("t", {"x": 10}, lambda x: x)
    with pytest.raises(Blocked):
        s.run("t", {"x": -10}, lambda x: x)


def test_limit_holds_under_threads(ran):
    s = Guard(rules("{effect: allow, limit: {max_calls: 5}}")).session({"id": 1})

    def go():
        try:
            s.run("t", {"x": 1}, lambda x: ran.append(x))
        except Blocked:
            pass
    ts = [threading.Thread(target=go) for _ in range(50)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(ran) == 5


# ---------------------------------------------------------------- approval
def test_approval_sees_the_request_and_only_true_counts(ran):
    seen = []
    refund(guard(approver=lambda r: seen.append(r) or True).session({"id": "c1"}), ran, amount=200)
    assert len(ran) == 1 and (seen[0].tool, seen[0].args["amount"], seen[0].reason) == ("refund", 200, "large refund")

    def crash(r):
        raise RuntimeError
    for approver in (None, crash, lambda r: False, lambda r: "yes", lambda r: 1, lambda r: None):
        with pytest.raises(Blocked):
            refund(guard(approver=approver).session({"id": "c1"}), ran, amount=200)
    assert len(ran) == 1


def test_async_approver_in_a_sync_call_is_not_a_yes(ran):
    async def yes(r):
        return True
    with pytest.raises(Blocked):
        refund(guard(approver=yes).session({"id": "c1"}), ran, amount=200)
    assert not ran


def test_conditions_are_checked_again_after_approval(ran, monkeypatch):
    def slow(r):
        monkeypatch.setitem(ORDERS, "o1", {"customer_id": "c1", "total": 60})
        return True
    with pytest.raises(Blocked, match="changed"):
        refund(guard(approver=slow).session({"id": "c1"}), ran, amount=200)
    assert not ran


def test_neither_approver_nor_lookup_can_change_what_runs(ran):
    def approver(r):
        r.args["amount"], r.user["id"] = 9999, "c2"
        return True

    def order(a, u):
        found = ORDERS.get(a["order_id"])
        a["amount"], u["id"] = 9999, "c2"
        return found
    g = Guard(Policy.from_text(RULES), facts={"order": order}, approver=approver)
    refund(g.session({"id": "c1"}), ran, amount=200)
    assert ran[0]["amount"] == 200


# ---------------------------------------------------------------- wrap, results, async
def test_wrap_keeps_signature_and_checks_positional_arguments(ran):
    def refund(order_id: str, amount: float, note: str = ""):
        """Refund an order."""
        ran.append((order_id, amount))
    g = guard().session({"id": "c1"}).wrap(refund)
    assert g.__name__ == "refund" and g.__doc__ == "Refund an order." and list(inspect.signature(g).parameters) == ["order_id", "amount", "note"]
    g("o1", 5)
    for bad in (("o2", 5), ("o1", 200)):
        with pytest.raises(Blocked):
            g(*bad)
    assert ran == [("o1", 5)] and not hasattr(g, "__wrapped__")
    with pytest.raises(PolicyError):
        guard().session({"id": 1}).wrap(lambda: 1, name="typo")


def test_wrap_sees_inside_kwargs(ran):
    def refund(order_id, **kw):
        ran.append(kw)
    g = guard().session({"id": "c1"}).wrap(refund)
    with pytest.raises(Blocked):
        g("o1", amount=5, force=True)
    g("o1", amount=5)
    assert ran == [{"amount": 5}]


def test_hidden_fields_are_removed_by_role():
    data = {"name": "Ann", "Card": "4111", "nested": [{"ssn": "1", "city": "Rome"}]}
    s = guard().session({"id": 1, "role": "support"})
    assert s.run("lookup", {"id": "1"}, lambda id: data) == {"name": "Ann", "nested": [{"city": "Rome"}]}
    assert guard().session({"id": 1, "role": "admin"}).run("lookup", {"id": "1"}, lambda id: data) == data
    for unfilterable in ("card 4111", ["card 4111"], object()):
        with pytest.raises(ResultWithheld):
            s.run("lookup", {"id": "1"}, lambda id: unfilterable)


def test_async_functions_and_approvers(ran):
    async def refund(order_id, amount):
        ran.append(amount)
        return "ok"

    async def yes(r):
        return True

    async def go():
        s = guard(approver=yes).session({"id": "c1"})
        assert await s.wrap(refund)("o1", 200) == "ok"
        with pytest.raises(Blocked):
            await s.wrap(refund)("o2", 5)
    asyncio.run(go())
    assert ran == [200]
    with pytest.raises(TypeError, match="run_async"):
        guard().session({"id": "c1"}).run("refund", {"order_id": "o1", "amount": 5}, refund)
    assert ran == [200]


def test_user_cannot_be_changed_after_the_session_starts():
    u = {"id": "c1"}
    s = guard().session(u)
    u["id"] = "c2"
    assert s.check("refund", {"order_id": "o1", "amount": 5}).effect == "allow"
    for bad in ({}, {"id": ""}, {"id": None}, None):
        with pytest.raises(ValueError):
            guard().session(bad)


# ---------------------------------------------------------------- audit
def test_audit_file(tmp_path, ran):
    f = tmp_path / "a.jsonl"
    s = guard(audit=f).session({"id": "c1", "role": "x"})
    refund(s, ran, amount=5)
    s.run("email", {"to": "a@shop.example", "body": "secret text"}, lambda **k: None)
    with pytest.raises(Blocked):
        refund(s, ran, amount=9999)
    rows = [json.loads(line) for line in f.read_text().splitlines()]
    assert [r["outcome"] for r in rows] == ["allowed", "done", "allowed", "done", "blocked"]
    assert rows[0]["args"]["amount"] == 5 and "secret text" not in f.read_text()


def test_nothing_runs_if_it_cannot_be_logged(ran):
    def broken(entry):
        raise OSError("disk full")
    with pytest.raises(OSError):
        refund(guard(audit=broken).session({"id": "c1"}), ran, amount=5)
    assert not ran


# ---------------------------------------------------------------- the rules file
@pytest.mark.parametrize("text,msg", [
    ("version: 2\ntools: {}", "version"),
    ("tools: {}", "missing"),
    ("version: 1\ntools: {t: {args: {}, rules: [{effect: alow}]}}", "effect"),
    ("version: 1\ntools: {t: {args: {}, rules: []}}", "non-empty"),
    ("version: 1\ntools: {t: {rules: [{effect: allow}]}}", "missing"),
    ("version: 1\ntools:\n  t: {args: {}, rules: [{effect: deny}]}\n  t: {args: {}, rules: [{effect: allow}]}", "twice"),
    ("version: 1\ntools: {t: {args: {x: number}, rules: [{effect: allow, when: {y: {lt: 1}}}]}}", "not a declared"),
    ("version: 1\ntools: {t: {args: {x: number}, rules: [{effect: allow, when: {x: {less: 1}}}]}}", "unknown key"),
    ("version: 1\ntools: {t: {args: {x: number}, rules: [{effect: allow, when: {x: {lt: '1'}}}]}}", "number"),
    ("version: 1\ntools: {t: {args: {x: number}, rules: [{effect: allow, when: {x: {}}}]}}", "no condition"),
    ("version: 1\ntools: {t: {args: {x: number}, rules: [{effect: allow, when: {x: {lt: $ordr.total}}}]}}", "not a declared"),
    ("version: 1\ntools: {t: {args: {x: string}, rules: [{effect: allow, when: {x: {matches: '('}}}]}}", "pattern"),
    ("version: 1\ntools: {t: {args: {x: strng}, rules: [{effect: allow}]}}", "type"),
    ("version: 1\ntools: {t: {args: {user.id: string}, rules: [{effect: allow}]}}", "plain name"),
    ("version: 1\ntools: {t: {args: {}, rules: [{effect: deny, limit: {max_calls: 1}}]}}", "no meaning"),
    ("version: 1\ntools: {t: {args: {}, rules: [{effect: allow, roles: admin}]}}", "list"),
    ("[1, 2", "YAML"), ("", "keys"),
])
def test_mistakes_are_load_errors(text, msg):
    with pytest.raises(PolicyError, match=msg):
        Policy.from_text(text)


def test_missing_lookup_function_is_an_error():
    with pytest.raises(PolicyError, match="order"):
        Guard(Policy.from_text(RULES))


def test_command_line(tmp_path, capsys):
    f = tmp_path / "r.yaml"
    f.write_text(RULES)
    assert main(["check", str(f)]) == 0
    out = capsys.readouterr().out
    assert "'body'" in out and "refund" not in out  # warns that no rule looks at it
    order = '{"order": {"customer_id": "c1", "total": 80}}'
    assert main(["explain", str(f), "refund", "--args", '{"order_id": "o1", "amount": 20}', "--user", '{"id": "c1"}', "--facts", order]) == 0
    assert main(["explain", str(f), "refund", "--args", '{"order_id": "o1", "amount": 90}', "--user", '{"id": "c1"}', "--facts", order]) == 1
    assert "DENY" in capsys.readouterr().out
    f.write_text("version: 1")
    assert main(["check", str(f)]) == 2
