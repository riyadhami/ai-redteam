"""Enforce a policy around the functions an agent can call."""
from __future__ import annotations

import copy
import datetime as dt
import functools
import inspect
import json
import threading
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .policy import Decision, Policy, PolicyError, Rule


class Blocked(Exception):
    """The action did not happen. The message is safe to hand back to the model."""

    def __init__(self, decision: Decision, message: str = ""):
        self.decision = decision
        super().__init__(message or f"Blocked by policy: {decision.reason}")


class ResultWithheld(Blocked):
    """The action DID happen, but its result could not be filtered, so it is not returned."""


@dataclass(frozen=True)
class ActionRequest:
    """What an approver is asked to decide."""

    tool: str
    args: dict[str, Any]
    user: dict[str, Any]
    reason: str


Approver = Callable[[ActionRequest], "bool | Awaitable[bool]"]
Fact = Callable[[dict, dict], "Mapping[str, Any] | None"]


class Guard:
    """Holds the rules, the trusted lookups and the counters. Create one per application.

    facts:    name -> function(args, user) returning trusted data from your own systems, or None.
    approver: called for 'approve' rules. Only a result of exactly True lets the action run. Without one, they are blocked.
    audit:    a file path (JSON lines) or a function that receives each entry.
    """

    def __init__(self, policy: Policy, *, facts: Mapping[str, Fact] | None = None, approver: Approver | None = None,
                 audit: str | Path | Callable[[dict], None] | None = None):
        self.policy, self.facts, self.approver, self._audit = policy, dict(facts or {}), approver, audit
        needed = {f for t in policy.tools.values() for f in t.facts}
        if gone := needed - set(self.facts):
            raise PolicyError(f"the rules file uses facts with no lookup function: {sorted(gone)}")
        self._lock = threading.RLock()
        self._used: dict[tuple, dict[str, float]] = {}

    @classmethod
    def from_file(cls, path: str | Path, **kw: Any) -> "Guard":
        return cls(Policy.from_file(path), **kw)

    def session(self, user: Mapping[str, Any]) -> "Session":
        """`user` must come from your own login system, never from the model or the conversation."""
        return Session(self, user)

    def _write(self, entry: dict) -> None:
        if self._audit is None:
            return
        if callable(self._audit):
            self._audit(entry)
            return
        with self._lock, open(self._audit, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=str) + "\n")


class Session:
    """One user's conversation with the agent."""

    def __init__(self, guard: Guard, user: Mapping[str, Any]):
        if not isinstance(user, Mapping) or not isinstance(user.get("id"), (str, int)) or user["id"] == "":
            raise ValueError("user needs an 'id'")
        self.guard, self.user, self.id = guard, copy.deepcopy(dict(user)), uuid.uuid4().hex

    # ---------------- public
    def check(self, tool: str, args: Mapping[str, Any]) -> Decision:
        """What would happen. Runs nothing, asks nobody, and does not use up any limit."""
        with self.guard._lock:
            return self._decide(tool, copy.deepcopy(args))

    def run(self, tool: str, args: Mapping[str, Any], fn: Callable[..., Any]) -> Any:
        """Run fn(**args) if the rules permit it. Otherwise raise Blocked."""
        args, decision = self._start(tool, args)
        if decision.effect == "approve":
            self._approved(tool, args, decision, self._ask(tool, args, decision))
            decision = self._claim(tool, args, decision)
        try:
            result = fn(**args)
        except Exception as e:
            self._log(tool, args, decision, "error", detail=type(e).__name__)
            raise
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError(f"{tool} is async: use run_async")
        return self._finish(tool, args, decision, result)

    async def run_async(self, tool: str, args: Mapping[str, Any], fn: Callable[..., Any]) -> Any:
        """Like run, for async functions and async approvers."""
        args, decision = self._start(tool, args)
        if decision.effect == "approve":
            answer = self._ask(tool, args, decision)
            if inspect.isawaitable(answer):
                try:
                    answer = await answer
                except Exception:
                    answer = False
            self._approved(tool, args, decision, answer)
            decision = self._claim(tool, args, decision)
        try:
            result = fn(**args)
            if inspect.isawaitable(result):
                result = await result
        except Exception as e:
            self._log(tool, args, decision, "error", detail=type(e).__name__)
            raise
        return self._finish(tool, args, decision, result)

    def wrap(self, fn: Callable[..., Any], name: str | None = None) -> Callable[..., Any]:
        """A guarded copy of fn with the same name and signature, to hand to an agent framework."""
        tool = name or fn.__name__
        if tool not in self.guard.policy.tools:
            raise PolicyError(f"'{tool}' is not in the rules file")
        sig = inspect.signature(fn)
        kinds = {p.name: p.kind for p in sig.parameters.values()}
        if any(k in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.POSITIONAL_ONLY) for k in kinds.values()):
            raise TypeError(f"{tool}: positional-only and *args parameters cannot be checked by name")

        def named(a: tuple, kw: dict) -> dict:
            out: dict[str, Any] = {}
            for k, v in sig.bind(*a, **kw).arguments.items():
                out.update(v if kinds[k] is inspect.Parameter.VAR_KEYWORD else {k: v})
            return out

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def guarded(*a: Any, **kw: Any) -> Any:
                return await self.run_async(tool, named(a, kw), fn)
        else:
            @functools.wraps(fn)
            def guarded(*a: Any, **kw: Any) -> Any:
                return self.run(tool, named(a, kw), fn)
        del guarded.__wrapped__  # do not hand out the unguarded function
        guarded.__signature__ = sig  # type: ignore[attr-defined]
        return guarded

    # ---------------- deciding
    def _decide(self, tool: str, args: Mapping[str, Any]) -> Decision:
        t = self.guard.policy.tools.get(tool) if isinstance(tool, str) else None
        facts: dict[str, Any] = {}
        if t and not Policy._bad_args(t, args):  # lookups never see malformed arguments
            for name in t.facts:
                try:
                    facts[name] = self.guard.facts[name](copy.deepcopy(dict(args)), copy.deepcopy(self.user))
                except Exception:
                    facts[name] = None  # unknown, so it cannot help the action
        return self.guard.policy.decide(tool, args, self.user, facts, within_limit=lambda r: self._within(tool, r, args))

    def _start(self, tool: str, args: Mapping[str, Any]) -> tuple[dict, Decision]:
        args = copy.deepcopy(args)  # what was checked is what runs
        with self.guard._lock:
            d = self._decide(tool, args)
            if d.effect == "allow":
                self._count(tool, d.rule, args)
        if d.effect == "deny":
            self._log(tool, args, d, "blocked")
            raise Blocked(d)
        self._log(tool, args, d, "allowed" if d.effect == "allow" else "waiting for approval")
        return dict(args), d

    def _ask(self, tool: str, args: dict, d: Decision) -> Any:
        if self.guard.approver is None:
            return False
        try:
            return self.guard.approver(ActionRequest(tool, copy.deepcopy(args), copy.deepcopy(self.user), d.reason))
        except Exception:
            return False

    def _approved(self, tool: str, args: dict, d: Decision, answer: Any) -> None:
        if inspect.iscoroutine(answer):
            answer.close()
        if answer is not True:
            self._log(tool, args, d, "not approved")
            raise Blocked(d, f"Blocked by policy: {d.reason}. It was not approved." if self.guard.approver else "")

    def _claim(self, tool: str, args: dict, d: Decision) -> Decision:
        """The world may have changed while a person was deciding, so check again."""
        with self.guard._lock:
            now = self._decide(tool, args)
            if now.rule is d.rule:
                self._count(tool, now.rule, args)
                self._log(tool, args, now, "approved")
                return now
        self._log(tool, args, now, "blocked", detail="the situation changed while waiting for approval")
        raise Blocked(now, "Blocked by policy: the situation changed while waiting for approval")

    # ---------------- limits
    def _key(self, tool: str, r: Rule) -> tuple:
        return (tool, r.number, r.limit.per, type(self.user["id"]).__name__, self.user["id"], self.id if r.limit.per == "session" else "")

    def _within(self, tool: str, r: Rule, args: Mapping) -> bool:
        used = self.guard._used.get(self._key(tool, r), {})
        if r.limit.max_calls is not None and used.get("", 0) + 1 > r.limit.max_calls:
            return False
        for a, cap in r.limit.max_total.items():
            v = args.get(a)
            if v is None or v < 0 or used.get(a, 0) + v > cap:  # a negative amount would refill the allowance
                return False
        return True

    def _count(self, tool: str, r: Rule | None, args: Mapping) -> None:
        """Counted before the action runs, and kept if it fails: it may have partly happened."""
        if r is None or r.limit is None:
            return
        used = self.guard._used.setdefault(self._key(tool, r), {})
        used[""] = used.get("", 0) + 1
        for a in r.limit.max_total:
            used[a] = used.get(a, 0) + args[a]

    # ---------------- results and audit
    def _finish(self, tool: str, args: dict, d: Decision, result: Any) -> Any:
        if d.rule and d.rule.hide:
            try:
                result = _without(result, d.rule.hide)
            except TypeError as e:
                self._log(tool, args, d, "done, result withheld", detail=str(e))
                raise ResultWithheld(d, "The action ran, but its result could not be filtered, so it is not shown.") from None
        self._log(tool, args, d, "done")
        return result

    def _log(self, tool: Any, args: Any, d: Decision, outcome: str, detail: str = "") -> None:
        t = self.guard.policy.tools.get(tool) if isinstance(tool, str) else None
        shown: Any = f"<{type(args).__name__}>"
        if isinstance(args, Mapping):
            shown = {str(k): _short(v) if t and k in t.args and not t.args[k].sensitive else "[hidden]" for k, v in args.items()}
        self.guard._write({"time": dt.datetime.now(dt.timezone.utc).isoformat(), "session": self.id, "user": self.user["id"], "role": self.user.get("role"),
                           "tool": str(tool), "args": shown, "outcome": outcome, "rule": d.rule.number if d.rule else None, "reason": d.reason,
                           "explanation": list(d.explanation), **({"detail": detail} if detail else {})})


def _short(v: Any) -> Any:
    return v[:500] + "..." if isinstance(v, str) and len(v) > 500 else v


def _without(v: Any, hide: frozenset[str], top: bool = True) -> Any:
    """A copy without the hidden fields. Only plain data can be filtered; anything else is an error."""
    if isinstance(v, Mapping):
        return {k: _without(x, hide, False) for k, x in v.items() if str(k).lower() not in hide}
    if isinstance(v, (list, tuple)):
        return [_without(x, hide, top) for x in v]
    if v is None or isinstance(v, (int, float, bool)) or (isinstance(v, (str, dt.date)) and not top):
        return v
    raise TypeError(f"cannot remove fields from a {type(v).__name__}")
