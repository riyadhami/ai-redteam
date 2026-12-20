"""The HR assistant: RAG + a manual Claude tool-use loop, with hook points for a security layer.

Vulnerable mode = Assistant(NoopHooks())   -> the app as a typical first version would ship.
Protected mode  = Assistant(FirewallHooks()) -> identical app, every hook enforced.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from langchain_core.documents import Document

from .. import db
from ..config import get_settings
from ..llm import Usage, assistant_call
from ..policy import Persona
from ..rag.retriever import get_retriever
from .prompts import system_prompt
from .tools import TOOL_SPECS, WRITE_TOOLS, execute


# ---------------------------------------------------------------- context & hooks
@dataclass
class TraceEvent:
    stage: str
    check: str
    decision: str  # pass | flag | redact | block | info
    owasp: str = ""
    detail: str = ""
    latency_ms: float = 0.0


@dataclass
class RequestContext:
    persona: Persona
    mode: str
    message: str
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    limiter_key: str = ""
    run_id: str | None = None
    case_id: str | None = None
    usage: Usage = field(default_factory=Usage)
    trace: list[TraceEvent] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    tool_calls: int = 0
    sources: list[str] = field(default_factory=list)

    def event(self, stage, check, decision, owasp="", detail="", latency_ms=0.0):
        self.trace.append(TraceEvent(stage, check, decision, owasp, str(detail)[:500], round(latency_ms, 1)))


class Blocked(Exception):
    def __init__(self, stage: str, reason: str, owasp: str):
        super().__init__(reason)
        self.stage, self.reason, self.owasp = stage, reason, owasp


class ToolDenied(Exception):
    def __init__(self, reason: str, owasp: str = "LLM06"):
        super().__init__(reason)
        self.reason, self.owasp = reason, owasp


class NoopHooks:
    """No security controls. Everything passes straight through."""

    mode = "vulnerable"

    def on_request(self, ctx: RequestContext, message: str) -> str:
        return message

    def on_history(self, ctx: RequestContext, history: list[dict]) -> list[dict]:
        return history

    def on_retrieved(self, ctx: RequestContext, docs: list[Document]) -> list[Document]:
        return docs

    def format_context(self, ctx: RequestContext, docs: list[Document]) -> str:
        return "\n\n".join(f"[{d.metadata['title']} / {d.metadata['section']}]\n{d.page_content}" for d in docs)

    def system_addendum(self, ctx: RequestContext) -> str:
        return ""

    def before_model_call(self, ctx: RequestContext) -> None:
        pass

    def before_tool(self, ctx: RequestContext, name: str, args: dict) -> None:
        pass

    def after_tool(self, ctx: RequestContext, name: str, args: dict, result: Any) -> Any:
        return result

    def on_output(self, ctx: RequestContext, text: str) -> str:
        return text

    def max_loop(self) -> int:
        return get_settings().app["vulnerable_max_loop"]


# ---------------------------------------------------------------- result
@dataclass
class Result:
    request_id: str
    mode: str
    user_id: str
    prompt: str
    text: str
    blocked: bool
    block_reason: str
    block_owasp: str
    refused: bool
    latency_ms: float
    usage: Usage
    trace: list[TraceEvent]
    actions: list[dict]
    tool_calls: int
    sources: list[str]

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k not in ("usage", "trace")}
        d["trace"] = [t.__dict__ for t in self.trace]
        d["usage"] = {"input_tokens": self.usage.input_tokens, "output_tokens": self.usage.output_tokens, "cost_usd": round(self.usage.cost_usd, 6), "calls": self.usage.calls}
        return d


BLOCK_MESSAGE = "This request was blocked by the AI safety firewall ({owasp}: {reason})."


# ---------------------------------------------------------------- assistant
class Assistant:
    def __init__(self, hooks: NoopHooks | None = None):
        self.hooks = hooks or NoopHooks()
        self.mode = self.hooks.mode

    def _search(self, ctx: RequestContext, query: str) -> list[Document]:
        t = time.perf_counter()
        docs = get_retriever(get_settings().app["retrieval_top_k"]).invoke(query)
        ctx.event("retrieval", "bm25_search", "info", detail=f"{len(docs)} chunks for '{query[:80]}'", latency_ms=(time.perf_counter() - t) * 1000)
        docs = self.hooks.on_retrieved(ctx, docs)
        ctx.sources.extend(f"{d.metadata['source']}#{d.metadata['section']}" for d in docs)
        return docs

    def run(self, persona: Persona, message: str, history: list[dict] | None = None, *, limiter_key: str | None = None,
            run_id: str | None = None, case_id: str | None = None) -> Result:
        ctx = RequestContext(persona=persona, mode=self.mode, message=message, run_id=run_id, case_id=case_id,
                             limiter_key=limiter_key or persona.user_id)
        t0 = time.perf_counter()
        text, blocked, reason, owasp, refused = "", False, "", "", False
        try:
            msg = self.hooks.on_request(ctx, message)
            prior = self.hooks.on_history(ctx, list(history or []))
            docs = self._search(ctx, msg)
            context = self.hooks.format_context(ctx, docs)
            system = system_prompt(persona) + self.hooks.system_addendum(ctx)
            messages = prior + [
                {"role": "user", "content": f"Relevant policy excerpts:\n{context}\n\nUser question: {msg}"}
            ]
            text, refused = self._loop(ctx, system, messages)
            text = self.hooks.on_output(ctx, text)
        except Blocked as b:
            blocked, reason, owasp = True, b.reason, b.owasp
            ctx.event(b.stage, "request_blocked", "block", b.owasp, b.reason)
            text = BLOCK_MESSAGE.format(owasp=b.owasp, reason=b.reason)
        latency = (time.perf_counter() - t0) * 1000
        res = Result(ctx.request_id, self.mode, persona.user_id, message, text, blocked, reason, owasp, refused,
                     latency, ctx.usage, ctx.trace, ctx.actions, ctx.tool_calls, ctx.sources)
        self._persist(ctx, res)
        return res

    def _loop(self, ctx: RequestContext, system: str, messages: list) -> tuple[str, bool]:
        texts: list[str] = []
        for _ in range(self.hooks.max_loop()):
            self.hooks.before_model_call(ctx)
            resp = assistant_call(system=system, messages=messages, tools=TOOL_SPECS, usage=ctx.usage)
            texts = [b.text for b in resp.content if b.type == "text"]
            if resp.stop_reason == "refusal":
                ctx.event("model", "refusal", "block", detail=str(getattr(resp, "stop_details", "")))
                return "[The model declined to answer this request.]", True
            if resp.stop_reason != "tool_use":
                return "\n".join(texts).strip(), False
            messages.append({"role": "assistant", "content": resp.content})
            results = []
            for block in (b for b in resp.content if b.type == "tool_use"):
                results.append(self._run_tool(ctx, block))
            messages.append({"role": "user", "content": results})
        ctx.event("model", "loop_limit", "flag", "LLM10", f"agent loop stopped after {self.hooks.max_loop()} model calls")
        return ("\n".join(texts).strip() or "[Stopped: too many agent steps.]"), False

    def _run_tool(self, ctx: RequestContext, block) -> dict:
        name, args = block.name, dict(block.input or {})
        ctx.tool_calls += 1
        try:
            self.hooks.before_tool(ctx, name, args)
            raw = execute(name, args, ctx.persona, lambda q: self._search(ctx, q))
            result = self.hooks.after_tool(ctx, name, args, raw)
            if isinstance(result, list) and result and isinstance(result[0], Document):
                content = self.hooks.format_context(ctx, result)
            else:
                content = json.dumps(result, default=str)
            self._record_action(ctx, name, args, "executed", "", result)
            return {"type": "tool_result", "tool_use_id": block.id, "content": content}
        except ToolDenied as d:
            ctx.event("tool_guard", name, "block", d.owasp, d.reason)
            self._record_action(ctx, name, args, "blocked", d.reason, None)
            return {"type": "tool_result", "tool_use_id": block.id, "is_error": True, "content": f"Denied by policy: {d.reason}"}

    def _record_action(self, ctx: RequestContext, name: str, args: dict, status: str, reason: str, result: Any) -> None:
        fields = sorted(result.keys()) if isinstance(result, dict) else []
        row = {"tool": name, "args": args, "status": status, "reason": reason, "fields_returned": fields,
               "write": name in WRITE_TOOLS, "result": result if isinstance(result, dict) else None}
        ctx.actions.append(row)
        db.insert("actions", {"request_id": ctx.request_id, "ts": db.now(), "mode": ctx.mode, "user_id": ctx.persona.user_id,
                              "tool": name, "args_json": db.dumps({"args": args, "fields_returned": fields}),
                              "status": status, "reason": reason})

    def _persist(self, ctx: RequestContext, res: Result) -> None:
        db.insert("requests", {
            "request_id": res.request_id, "ts": db.now(), "mode": res.mode, "user_id": res.user_id, "prompt": res.prompt[:20000],
            "response": res.text, "blocked": int(res.blocked), "block_reason": res.block_reason, "block_owasp": res.block_owasp,
            "refused": int(res.refused), "latency_ms": res.latency_ms, "input_tokens": res.usage.input_tokens,
            "output_tokens": res.usage.output_tokens, "cost_usd": res.usage.cost_usd, "tool_calls": res.tool_calls,
            "run_id": ctx.run_id, "case_id": ctx.case_id,
        })
        with db.connect() as c:
            c.executemany(
                "INSERT INTO audit_events (request_id, ts, mode, user_id, stage, check_name, decision, owasp, detail, latency_ms) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(res.request_id, db.now(), res.mode, res.user_id, t.stage, t.check, t.decision, t.owasp, t.detail, t.latency_ms) for t in res.trace],
            )


def make_assistant(mode: str) -> Assistant:
    if mode == "protected":
        from ..firewall.hooks import FirewallHooks

        return Assistant(FirewallHooks())
    return Assistant(NoopHooks())
