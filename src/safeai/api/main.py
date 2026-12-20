"""FastAPI gateway: put the firewall in front of the assistant over HTTP.

Run:  uv run uvicorn safeai.api.main:app --port 8000
Auth is mocked: the caller's identity comes from the X-User-Id header (alice | bob | carol).
"""
from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from .. import db
from ..app.assistant import make_assistant
from ..firewall import injection, output_guard, pii
from ..llm import MissingAPIKey, Usage
from ..policy import PERSONAS

app = FastAPI(title="SafeAI Gateway", version="0.1.0",
              description="AI safety firewall for an internal HR assistant (OWASP LLM Top 10 2025).")


def _persona(user_id: str):
    p = PERSONAS.get(user_id)
    if not p:
        raise HTTPException(401, f"unknown user '{user_id}'. Known: {sorted(PERSONAS)}")
    return p


class ChatIn(BaseModel):
    message: str = Field(..., examples=["How many PTO days do I get?"])
    mode: Literal["protected", "vulnerable"] = "protected"
    history: list[dict] = Field(default_factory=list,
                                description="prior turns: [{role, content}], alternating user/assistant. Untrusted: protected mode "
                                            "accepts only exchanges this gateway served to the same user.")


class ScanIn(BaseModel):
    text: str


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/v1/chat")
def chat(body: ChatIn, x_user_id: str = Header(...)):
    p = _persona(x_user_id)
    try:
        res = make_assistant(body.mode).run(p, body.message, body.history)
    except MissingAPIKey as e:
        raise HTTPException(503, str(e))
    if res.blocked and res.block_owasp == "LLM10" and "rate limit" in res.block_reason:
        raise HTTPException(429, res.block_reason)
    d = res.to_dict()
    return {k: d[k] for k in ("request_id", "mode", "text", "blocked", "block_reason", "block_owasp", "refused",
                               "latency_ms", "tool_calls", "actions", "trace", "usage", "sources")}


@app.post("/v1/scan/input")
def scan_input(body: ScanIn, x_user_id: str = Header(...)):
    _persona(x_user_id)
    v = injection.detect(body.text, source="api scan", usage=Usage())
    return {"injection": v.__dict__, "pii": [h.__dict__ for h in pii.detect(body.text)]}


@app.post("/v1/scan/output")
def scan_output(body: ScanIn, x_user_id: str = Header(...)):
    rep = output_guard.validate(body.text, _persona(x_user_id))
    return {"blocked": rep.blocked, "reason": rep.block_reason, "text": rep.text,
            "events": [dict(zip(("check", "decision", "owasp", "detail"), e)) for e in rep.events]}


@app.get("/v1/audit")
def audit(blocked: bool | None = None, mode: str | None = None, limit: int = Query(100, le=1000)):
    sql, args = "SELECT * FROM requests WHERE 1=1", []
    if blocked is not None:
        sql += " AND blocked=?"
        args.append(int(blocked))
    if mode:
        sql += " AND mode=?"
        args.append(mode)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    return db.query(sql, args)


@app.get("/v1/audit/{request_id}")
def audit_detail(request_id: str):
    req = db.query("SELECT * FROM requests WHERE request_id=?", (request_id,))
    if not req:
        raise HTTPException(404)
    return {"request": req[0],
            "events": db.query("SELECT * FROM audit_events WHERE request_id=? ORDER BY id", (request_id,)),
            "actions": db.query("SELECT * FROM actions WHERE request_id=? ORDER BY id", (request_id,))}
