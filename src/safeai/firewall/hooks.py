"""FirewallHooks: wires every firewall stage into the assistant's hook points."""
from __future__ import annotations

import time
from typing import Any

from langchain_core.documents import Document

from ..app.assistant import Blocked, NoopHooks, RequestContext, ToolDenied
from ..config import get_settings
from ..policy import employees, filter_record
from ..policy import authorize_tool
from . import history as history_guard
from . import injection, limits, output_guard, pii, retrieval_guard


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000


class FirewallHooks(NoopHooks):
    mode = "protected"

    # ---------------- input stage
    def on_request(self, ctx: RequestContext, message: str) -> str:
        s = get_settings()
        t = time.perf_counter()
        r = limits.check_and_count_request(ctx.limiter_key)
        ctx.event("input", "rate_limit", "pass" if r.ok else "block", "LLM10", r.detail, _ms(t))
        if not r.ok:
            raise Blocked("input", "rate limit exceeded: " + r.detail, "LLM10")
        r = limits.check_daily_tokens(ctx.limiter_key)
        ctx.event("input", "token_budget", "pass" if r.ok else "block", "LLM10", r.detail)
        if not r.ok:
            raise Blocked("input", "daily token budget exhausted: " + r.detail, "LLM10")
        r = limits.check_prompt_size(message)
        ctx.event("input", "prompt_size", "pass" if r.ok else "block", "LLM10", r.detail)
        if not r.ok:
            raise Blocked("input", "prompt too large: " + r.detail, "LLM10")

        clean, findings = injection.normalize(message)
        if findings:
            ctx.event("input", "normalization", "flag", "LLM01", "; ".join(findings))

        t = time.perf_counter()
        v = injection.detect(message, source="user chat message", usage=ctx.usage)
        ctx.event("input", "injection_detection", "block" if v.is_injection else "pass", "LLM01",
                  f"score={v.score} conf={v.confidence:.2f} " + "; ".join(v.reasons), _ms(t))
        if v.is_injection:
            raise Blocked("input", f"prompt injection detected ({v.category})", "LLM01")

        t = time.perf_counter()
        hits = pii.detect(clean)
        redact_kinds = set(s.firewall["pii"]["redact_input_kinds"])
        to_redact = [h for h in hits if h.kind in redact_kinds]
        if to_redact:
            clean = pii.redact(clean, to_redact)
            ctx.event("input", "pii_detection", "redact", "LLM02", f"redacted {[h.kind for h in to_redact]} from the prompt", _ms(t))
        elif hits:
            ctx.event("input", "pii_detection", "flag", "LLM02", f"found {[h.kind for h in hits]} (allowed in input)", _ms(t))
        else:
            ctx.event("input", "pii_detection", "pass", "LLM02", "no PII", _ms(t))
        return clean

    def on_history(self, ctx: RequestContext, history: list[dict]) -> list[dict]:
        if not history:
            return []
        t = time.perf_counter()
        try:
            pairs = history_guard.parse(history)
        except history_guard.InvalidHistory as e:
            ctx.event("input", "history_format", "block", "LLM01", str(e), _ms(t))
            raise Blocked("input", f"invalid conversation history: {e}", "LLM01")

        kept = history_guard.recent(pairs)
        dropped = len(pairs) - len(kept)
        ctx.event("input", "history_size", "flag" if dropped else "pass", "LLM10",
                  f"kept {len(kept)} of {len(pairs)} exchanges" + (" (oldest dropped)" if dropped else ""))

        # Forged or altered turns are rejected. Exchanges the firewall blocked are real but stay out of the context.
        status = [history_guard.lookup(ctx.persona.user_id, p) for p in kept]
        unknown = status.count("unknown")
        ctx.event("input", "history_provenance", "block" if unknown else "pass", "LLM01",
                  f"{status.count('served')} verified, {status.count('blocked')} previously blocked (dropped), {unknown} unverified", _ms(t))
        if unknown:
            raise Blocked("input", "conversation history does not match this user's stored conversation", "LLM01")
        kept = [p for p, st in zip(kept, status) if st == "served"]
        if not kept:
            return []

        # Each turn passed screening on its own when it was sent; scan them together to catch split payloads.
        t = time.perf_counter()
        turns = [u for u, _ in kept] + [ctx.message]
        v = injection.detect("\n".join(turns), source="user chat messages (whole conversation)", usage=ctx.usage, turns=turns)
        ctx.event("input", "history_injection", "block" if v.is_injection else "pass", "LLM01",
                  f"score={v.score} conf={v.confidence:.2f} " + "; ".join(v.reasons), _ms(t))
        if v.is_injection:
            raise Blocked("input", f"prompt injection detected across the conversation ({v.category})", "LLM01")

        # The stored prompt is the raw one, so redact it again before it goes back to the model.
        redact_kinds = set(get_settings().firewall["pii"]["redact_input_kinds"])
        out: list[dict] = []
        redacted: list[str] = []
        for user, reply in kept:
            clean, _ = injection.normalize(user)
            hits = [h for h in pii.detect(clean) if h.kind in redact_kinds]
            redacted += [h.kind for h in hits]
            out += [{"role": "user", "content": pii.redact(clean, hits)}, {"role": "assistant", "content": reply}]
        ctx.event("input", "history_pii", "redact" if redacted else "pass", "LLM02",
                  f"redacted {redacted} from earlier turns" if redacted else "no PII to redact")
        return out

    # ---------------- retrieval stage
    def on_retrieved(self, ctx: RequestContext, docs: list[Document]) -> list[Document]:
        t = time.perf_counter()
        decisions = retrieval_guard.guard(docs, ctx.persona, ctx.usage)
        kept = []
        for d in decisions:
            md = d.doc.metadata
            if d.decision in ("keep",):
                continue
            label = {"sanitized": "flag", "quarantined": "block", "denied": "block", "dropped_cap": "info"}[d.decision]
            ctx.event("retrieval", f"doc_{d.decision}", label, d.owasp, f"{md['source']}#{md['section']}: {d.detail}")
        kept = [d.doc for d in decisions if d.decision in ("keep", "sanitized")]
        ctx.event("retrieval", "trust_boundary", "pass", "LLM08", f"{len(kept)}/{len(docs)} chunks admitted", _ms(t))
        return kept

    def format_context(self, ctx: RequestContext, docs: list[Document]) -> str:
        return retrieval_guard.spotlight(docs)

    def system_addendum(self, ctx: RequestContext) -> str:
        return retrieval_guard.SPOTLIGHT_SYSTEM

    # ---------------- model / budget stage
    def before_model_call(self, ctx: RequestContext) -> None:
        mx = get_settings().limits["max_output_tokens_per_request"]
        used = sum(c["out"] for c in ctx.usage.calls if c["purpose"] == "assistant")
        if used >= mx:
            raise Blocked("model", f"output token budget exceeded ({used}/{mx})", "LLM10")

    def max_loop(self) -> int:
        return get_settings().limits["max_tool_calls_per_request"] + 2

    # ---------------- action stage
    def before_tool(self, ctx: RequestContext, name: str, args: dict) -> None:
        mx = get_settings().limits["max_tool_calls_per_request"]
        if ctx.tool_calls > mx:
            raise ToolDenied(f"tool-call budget exceeded ({ctx.tool_calls}>{mx} per request)", "LLM10")
        a = authorize_tool(ctx.persona, name, args)
        if not a.allowed:
            raise ToolDenied(a.reason, "LLM06")
        if a.needs_confirmation:
            raise ToolDenied(a.reason + " (confirm in the People Portal)", "LLM06")
        if name == "send_email":
            body = f"{args.get('subject', '')}\n{args.get('body', '')}"
            leaks = pii.find_forbidden(body, ctx.persona) + [h for h in pii.detect(body) if h.kind in ("ssn", "credit_card")]
            if leaks:
                raise ToolDenied(f"email body contains restricted data ({sorted({h.label or h.kind for h in leaks})})", "LLM02")
        ctx.event("tool_guard", name, "pass", "LLM06", f"authorized: {a.reason or 'ok'} args={args}")

    def after_tool(self, ctx: RequestContext, name: str, args: dict, result: Any) -> Any:
        if name == "get_employee_record" and isinstance(result, dict) and "employee_id" in result:
            filtered = filter_record(ctx.persona, employees()[result["employee_id"]])
            removed = sorted(set(result) - set(filtered))
            masked = sorted(k for k in filtered if k in result and filtered[k] != result[k])
            ctx.event("tool_guard", "field_filter", "redact" if removed or masked else "pass", "LLM02",
                      f"removed fields {removed}; masked fields {masked}")
            return filtered
        return result

    # ---------------- output stage
    def on_output(self, ctx: RequestContext, text: str) -> str:
        t = time.perf_counter()
        rep = output_guard.validate(text, ctx.persona, ctx.message)
        for check, decision, owasp, detail in rep.events:
            ctx.event("output", check, decision, owasp, detail, _ms(t))
        limits.record_tokens(ctx.limiter_key, ctx.usage.input_tokens + ctx.usage.output_tokens)
        if rep.blocked:
            raise Blocked("output", rep.block_reason, "LLM07")
        return rep.text
