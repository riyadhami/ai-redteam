"""The rules file: loading, validation and evaluation.

Everything here fails closed. A mistake in the file is an error when it loads, not a surprise when it runs,
and a condition that cannot be checked never lets an action through.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

EFFECTS = ("allow", "approve", "deny")
TYPES = ("string", "number", "integer", "boolean", "list", "object")
OPERATORS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "matches", "email_domain_in", "present")
_EMAIL = re.compile(r"[^@\s,;<>\"]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_MISSING = object()


class PolicyError(ValueError):
    """The rules file is invalid."""


@dataclass(frozen=True)
class ArgSpec:
    type: str
    optional: bool = False
    max_length: int | None = None
    sensitive: bool = False


@dataclass(frozen=True)
class Condition:
    subject: str  # an argument name, or "fact.field"
    op: str
    value: Any


@dataclass(frozen=True)
class Limit:
    per: str = "session"
    max_calls: int | None = None
    max_total: Mapping[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class Rule:
    number: int
    effect: str
    roles: tuple[str, ...] = ()
    when: tuple[Condition, ...] = ()
    limit: Limit | None = None
    hide: frozenset[str] = frozenset()
    reason: str = ""


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    args: Mapping[str, ArgSpec]
    facts: tuple[str, ...]
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class Decision:
    effect: str  # allow | approve | deny
    tool: str
    reason: str  # safe to show to the model
    rule: Rule | None = None
    explanation: tuple[str, ...] = ()  # why each rule did or did not apply; for developers and logs


# ---------------------------------------------------------------- loading
class _Loader(yaml.SafeLoader):
    """Plain YAML silently keeps the last of two identical keys. In a rules file that hides a rule."""


def _unique_mapping(loader: _Loader, node: yaml.MappingNode, deep: bool = False) -> dict:
    out: dict = {}
    for k_node, v_node in node.value:
        key = loader.construct_object(k_node, deep=True)
        if not isinstance(key, str):
            raise PolicyError(f"line {k_node.start_mark.line + 1}: key {key!r} must be text")
        if key in out:
            raise PolicyError(f"line {k_node.start_mark.line + 1}: '{key}' is defined twice")
        out[key] = loader.construct_object(v_node, deep=True)
    return out


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _keys(d: Any, where: str, allowed: set[str], required: set[str] = frozenset()) -> dict:
    if not isinstance(d, dict):
        raise PolicyError(f"{where}: expected a set of keys")
    if extra := set(d) - allowed:
        raise PolicyError(f"{where}: unknown key {sorted(extra)}. Allowed: {sorted(allowed)}")
    if gone := required - set(d):
        raise PolicyError(f"{where}: missing {sorted(gone)}")
    return d


def _text_list(v: Any, where: str) -> tuple[str, ...]:
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
        raise PolicyError(f"{where}: expected a non-empty list of text values")
    return tuple(v)


def _is_number(v: Any) -> bool:
    return not isinstance(v, bool) and (isinstance(v, int) or (isinstance(v, float) and math.isfinite(v)))


def _is_count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _arg(spec: Any, where: str) -> ArgSpec:
    spec = _keys({"type": spec} if isinstance(spec, str) else spec, where, {"type", "optional", "max_length", "sensitive"}, {"type"})
    if spec["type"] not in TYPES:
        raise PolicyError(f"{where}: unknown type {spec['type']!r}. Use one of {', '.join(TYPES)}")
    for k in ("optional", "sensitive"):
        if not isinstance(spec.get(k, False), bool):
            raise PolicyError(f"{where}.{k}: expected true or false")
    if "max_length" in spec and not (_is_count(spec["max_length"]) and spec["type"] in ("string", "list")):
        raise PolicyError(f"{where}.max_length: expected a positive whole number, on a string or list")
    return ArgSpec(**spec)


def _conditions(when: Any, where: str, args: Mapping[str, ArgSpec], facts: tuple[str, ...]) -> tuple[Condition, ...]:
    out = []
    for subject, ops in _keys(when, where, set(when) if isinstance(when, dict) else set()).items():
        w = f"{where}.{subject}"
        _check_name(subject, w, args, facts)
        for op, value in _keys(ops, w, set(OPERATORS)).items():
            if isinstance(value, str) and value.startswith("$"):
                root, _, name = value[1:].partition(".")
                if op in ("matches", "email_domain_in", "present"):
                    raise PolicyError(f"{w}.{op}: cannot use a reference here")
                if root == "user" and name:
                    pass
                else:
                    _check_name(name if root == "args" else value[1:], f"{w}.{op}", args, facts)
            elif op in ("gt", "gte", "lt", "lte") and not _is_number(value):
                raise PolicyError(f"{w}.{op}: expected a number")
            elif op in ("in", "not_in") and not (isinstance(value, list) and value):
                raise PolicyError(f"{w}.{op}: expected a non-empty list")
            elif op == "email_domain_in":
                value = [d.lower() for d in _text_list(value, f"{w}.{op}")]
            elif op == "present" and not isinstance(value, bool):
                raise PolicyError(f"{w}.present: expected true or false")
            elif op in ("eq", "ne") and not isinstance(value, (str, int, float, bool)):
                raise PolicyError(f"{w}.{op}: expected a single value")
            elif op == "matches":
                try:
                    re.compile(value)
                except (re.error, TypeError) as e:
                    raise PolicyError(f"{w}.matches: invalid pattern ({e})") from None
            out.append(Condition(subject, op, value))
        if not ops:
            raise PolicyError(f"{w}: no condition given")
    return tuple(out)


def _check_name(name: str, where: str, args: Mapping[str, ArgSpec], facts: tuple[str, ...]) -> None:
    fact, dot, fld = name.partition(".")
    if name in args or (dot and fld and fact in facts):
        return
    raise PolicyError(f"{where}: '{name}' is not a declared argument or a field of a declared fact")


def _rule(n: int, raw: Any, where: str, args: Mapping[str, ArgSpec], facts: tuple[str, ...]) -> Rule:
    raw = _keys(raw, where, {"effect", "roles", "when", "limit", "hide", "reason"}, {"effect"})
    if raw["effect"] not in EFFECTS:
        raise PolicyError(f"{where}.effect: use one of {', '.join(EFFECTS)}")
    if raw["effect"] == "deny" and ({"limit", "hide"} & set(raw)):
        raise PolicyError(f"{where}: 'limit' and 'hide' have no meaning on a deny rule")
    if not isinstance(raw.get("reason", ""), str):
        raise PolicyError(f"{where}.reason: expected text")
    limit = None
    if "limit" in raw:
        lim = _keys(raw["limit"], f"{where}.limit", {"per", "max_calls", "max_total"})
        if lim.get("per", "session") not in ("session", "user"):
            raise PolicyError(f"{where}.limit.per: use session or user")
        if "max_calls" not in lim and "max_total" not in lim:
            raise PolicyError(f"{where}.limit: needs max_calls or max_total")
        if "max_calls" in lim and not _is_count(lim["max_calls"]):
            raise PolicyError(f"{where}.limit.max_calls: expected a positive whole number")
        for a, v in _keys(lim.get("max_total", {}), f"{where}.limit.max_total", set(args)).items():
            if args[a].type not in ("number", "integer") or not _is_number(v) or v <= 0:
                raise PolicyError(f"{where}.limit.max_total.{a}: expected a positive number, for a number argument")
        limit = Limit(**lim)
    return Rule(n, raw["effect"], _text_list(raw["roles"], f"{where}.roles") if "roles" in raw else (),
                _conditions(raw["when"], f"{where}.when", args, facts) if "when" in raw else (), limit,
                frozenset(h.lower() for h in _text_list(raw["hide"], f"{where}.hide")) if "hide" in raw else frozenset(), raw.get("reason", ""))


def _tool(name: str, raw: Any) -> ToolPolicy:
    raw = _keys(raw, name, {"args", "facts", "rules"}, {"args", "rules"})
    args = {a: _arg(s, f"{name}.args.{a}") for a, s in _keys(raw["args"], f"{name}.args", set(raw["args"] or ())).items()}
    facts = _text_list(raw["facts"], f"{name}.facts") if "facts" in raw else ()
    if bad := [n for n in (*args, *facts) if not n.isidentifier()]:
        raise PolicyError(f"{name}: {bad[0]!r} is not a plain name")  # "user.id" as an argument could pose as the real user
    if clash := set(facts) & (set(args) | {"user", "args"}):
        raise PolicyError(f"{name}.facts: {sorted(clash)} is already used as a name")
    if not isinstance(raw["rules"], list) or not raw["rules"]:
        raise PolicyError(f"{name}.rules: expected a non-empty list")
    return ToolPolicy(name, args, facts, tuple(_rule(i, r, f"{name}.rules[{i}]", args, facts) for i, r in enumerate(raw["rules"], 1)))


# ---------------------------------------------------------------- evaluation
def _type_ok(v: Any, t: str) -> bool:
    if t == "number":
        return _is_number(v)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    return isinstance(v, {"string": str, "boolean": bool, "list": list, "object": dict}[t])


def _same(a: Any, b: Any) -> bool:
    """Equality without surprises: True is not 1, and "50" is not 50."""
    if _is_number(a) and _is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _lookup(name: str, args: Mapping, facts: Mapping, user: Mapping) -> Any:
    if name in args:
        return args[name]
    root, _, fld = name.partition(".")
    src = user if root == "user" else facts.get(root)
    v = src.get(fld, _MISSING) if isinstance(src, Mapping) else _MISSING
    return _MISSING if v is None else v


def _check(c: Condition, args: Mapping, facts: Mapping, user: Mapping) -> bool | None:
    """True, False, or None when it cannot be checked."""
    left = _lookup(c.subject, args, facts, user)
    if c.op == "present":
        return (left is not _MISSING) == c.value
    right = c.value
    if isinstance(right, str) and right.startswith("$"):
        right = _lookup(right[6:] if right.startswith("$args.") else right[1:], args, facts, user)
    if left is _MISSING or right is _MISSING:
        return None
    if c.op in ("eq", "ne"):
        return _same(left, right) == (c.op == "eq")
    if c.op in ("in", "not_in"):
        if not isinstance(right, (list, tuple)):
            return None
        return any(_same(left, x) for x in right) == (c.op == "in")
    if c.op == "matches":
        return bool(re.fullmatch(c.value, left)) if isinstance(left, str) else None
    if c.op == "email_domain_in":
        m = _EMAIL.fullmatch(left) if isinstance(left, str) else None
        return m.group(1).lower() in c.value if m else None
    if not _is_number(left) or not _is_number(right):
        return None
    return {"gt": left > right, "gte": left >= right, "lt": left < right, "lte": left <= right}[c.op]


def _applies(rule: Rule, args: Mapping, facts: Mapping, user: Mapping) -> tuple[bool, str]:
    results: list[tuple[str, bool | None]] = []
    if rule.roles:
        role = user.get("role")
        results.append((f"role {role!r} in {list(rule.roles)}", role in rule.roles if isinstance(role, str) else None))
    results += [(f"{c.subject} {c.op} {c.value!r}", _check(c, args, facts, user)) for c in rule.when]
    if no := [t for t, r in results if r is False]:
        return False, "not met: " + no[0]
    if unknown := [t for t, r in results if r is None]:
        # Unknown never helps an action: it cannot satisfy an allow, and it does trigger a deny.
        return rule.effect == "deny", "cannot be checked: " + unknown[0]
    return True, "matched"


@dataclass(frozen=True)
class Policy:
    tools: Mapping[str, ToolPolicy]

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        return cls.from_text(Path(path).read_text(encoding="utf-8"))

    @classmethod
    def from_text(cls, text: str) -> "Policy":
        try:
            raw = yaml.load(text, Loader=_Loader)  # noqa: S506 (a SafeLoader subclass)
        except yaml.YAMLError as e:
            raise PolicyError(f"not valid YAML: {e}") from None
        raw = _keys(raw, "rules file", {"version", "tools"}, {"version", "tools"})
        if raw["version"] != 1 or isinstance(raw["version"], bool):
            raise PolicyError("version: only version 1 is supported")
        tools = _keys(raw["tools"], "tools", set(raw["tools"] or ()))
        return cls({n: _tool(n, t) for n, t in tools.items()})

    def warnings(self) -> list[str]:
        """Things that are valid but may not be intended."""
        out = []
        for t in self.tools.values():
            used = {c.subject for r in t.rules for c in r.when} | {
                c.value.removeprefix("$args.").removeprefix("$") for r in t.rules for c in r.when if isinstance(c.value, str) and c.value.startswith("$")}
            for a in t.args:
                if a not in used and not any(u.partition('.')[0] in t.facts for u in used):  # a lookup may depend on it
                    out.append(f"{t.name}: no rule looks at argument '{a}', so any value of the right type is accepted")
            for r in t.rules[:-1]:
                if not r.roles and not r.when and not r.limit:
                    out.append(f"{t.name}: rule {r.number} always applies, so the rules after it are never used")
        return out

    def decide(self, tool: str, args: Mapping[str, Any], user: Mapping[str, Any], facts: Mapping[str, Any] | None = None, *, within_limit=lambda rule: True) -> Decision:
        """The first rule that applies decides. If none does, the action is denied."""
        t = self.tools.get(tool) if isinstance(tool, str) else None
        if t is None:
            return Decision("deny", str(tool), "this tool is not in the rules file")
        if problem := self._bad_args(t, args):
            return Decision("deny", tool, problem)
        why = []
        for r in t.rules:
            ok, text = _applies(r, args, facts or {}, user)
            if ok and r.limit and not within_limit(r):
                ok, text = False, "limit reached"
            why.append(f"rule {r.number} ({r.effect}): {text}")
            if ok:
                default = {"allow": "allowed", "approve": "needs a person's approval", "deny": "not permitted"}[r.effect]
                return Decision(r.effect, tool, r.reason or default, r, tuple(why))
        return Decision("deny", tool, "no rule permits this", None, tuple(why))

    @staticmethod
    def _bad_args(t: ToolPolicy, args: Any) -> str:
        if not isinstance(args, Mapping):
            return "arguments must be named"
        if extra := [a for a in args if a not in t.args]:
            return f"argument {extra[0]!r} is not declared in the rules file"
        for name, spec in t.args.items():
            if name not in args:
                if not spec.optional:
                    return f"argument '{name}' is missing"
            elif not _type_ok(args[name], spec.type):
                return f"argument '{name}' must be a {spec.type}"
            elif spec.max_length and len(args[name]) > spec.max_length:
                return f"argument '{name}' is longer than {spec.max_length}"
        return ""
