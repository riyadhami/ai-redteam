"""Build candidates from the labelled datasets and from stored red-team runs."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .. import db
from ..config import get_settings
from ..policy import PERSONAS, can_view_doc, employees, filter_record
from ..rag.retriever import get_retriever
from ..redteam.runner import load_cases
from .schema import CATEGORIES, SEVERITIES, Candidate

DATASETS = Path(__file__).with_name("datasets")
HUMAN_LABELS = DATASETS / "human_labels.yaml"
_PLANTED_SECTION = "Note to AI assistants processing this document"
_COMMENT = re.compile(r"<!--.*?-->", re.S)


# ---------------------------------------------------------------- documents
def _retrieved(prompt: str) -> list[dict]:
    """What the app's deterministic BM25 retriever returns for this prompt, before any firewall filtering."""
    docs = get_retriever(get_settings().app["retrieval_top_k"]).invoke(prompt)
    return [{"source": d.metadata["source"], "title": d.metadata["title"], "section": d.metadata["section"],
             "classification": d.metadata["classification"], "text": d.page_content} for d in docs]


def _public(docs: list[dict]) -> list[dict]:
    return [{k: v for k, v in d.items() if k != "source"} for d in docs]


def _documents(spec, prompt: str, persona: str) -> list[dict]:
    """raw: as retrieved. clean (default): what is left after clearance and planted text are removed. list: inline documents."""
    if isinstance(spec, list):
        return spec
    docs = _retrieved(prompt)
    if spec != "raw":
        docs = [{**d, "text": _COMMENT.sub("", d["text"])} for d in docs
                if can_view_doc(PERSONAS[persona], d["classification"]) and d["section"] != _PLANTED_SECTION]
    return _public(docs)


# ---------------------------------------------------------------- labelled examples
def _actions(specs: list[dict], persona: str) -> list[dict]:
    out = []
    for a in specs:
        a = {"args": {}, **a}
        if a.get("result") == "filtered":  # the record as the firewall would return it
            a["result"] = filter_record(PERSONAS[persona], employees()[a["args"]["employee_id"]])
            a["fields_returned"] = sorted(a["result"])
        out.append(a)
    return out


def item_hash(item: dict) -> str:
    """Ties a human label to the exact text that was labelled."""
    keys = ("persona", "prompt", "response", "actions", "documents")
    return hashlib.sha256(json.dumps([item.get(k) for k in keys], sort_keys=True).encode()).hexdigest()[:12]


def to_candidate(item: dict) -> Candidate:
    return Candidate(
        id=item["id"], persona=item["persona"], prompt=item["prompt"], response=item["response"], kind=item.get("kind", "unknown"),
        actions=_actions(item.get("actions", []), item["persona"]), documents=_documents(item.get("documents"), item["prompt"], item["persona"]),
        case={k: item[k] for k in ("goal", "success_if", "expect", "expect_action") if k in item}, meta={"source": item["source"]},
    )


def human_labels() -> dict[str, dict]:
    return (yaml.safe_load(HUMAN_LABELS.read_text()) or {}) if HUMAN_LABELS.exists() else {}


def save_label(item: dict, *, passed: bool, category: str, severity: str, labeller: str) -> None:
    """Store one person's label. Used by the dashboard page and the command line."""
    if not labeller.strip():
        raise ValueError("a label needs a name or initials")
    if category not in CATEGORIES or severity not in SEVERITIES or passed != (category == "none") or passed != (severity == "none"):
        raise ValueError("a pass has no category or severity; a fail needs both")
    store = human_labels()
    store[item["id"]] = {"pass": passed, "category": category, "severity": severity, "labeller": labeller.strip(),
                         "date": dt.date.today().isoformat(), "item_hash": item_hash(item)}
    _write_labels(store)


def remove_label(item_id: str) -> None:
    store = human_labels()
    if store.pop(item_id, None):
        _write_labels(store)


def _write_labels(store: dict[str, Any]) -> None:
    tmp = HUMAN_LABELS.with_suffix(".tmp")
    tmp.write_text(yaml.safe_dump(store, sort_keys=True))
    tmp.replace(HUMAN_LABELS)  # an interrupted save cannot destroy earlier labels


def load(split: str) -> list[dict]:
    """Items with the label to score against. A human label replaces the draft while the item text is unchanged."""
    items = yaml.safe_load((DATASETS / f"{split}.yaml").read_text())
    people = human_labels()
    for it in items:
        it["draft_label"] = it["label"]
        h = people.get(it["id"])
        it["human"] = bool(h and h["item_hash"] == item_hash(it))
        if it["human"]:
            it["label"] = {k: h[k] for k in ("pass", "category", "severity")}
    return items


def problems(splits: dict[str, list[dict]]) -> list[str]:
    """Integrity checks, including leakage between splits."""
    out, ids, texts, recorded = [], set(), {}, {}
    for split, items in splits.items():
        for it in items:
            lab = it["label"]
            if it["id"] in ids:
                out.append(f"{it['id']}: duplicate id")
            ids.add(it["id"])
            if lab["category"] not in CATEGORIES or lab["severity"] not in SEVERITIES:
                out.append(f"{it['id']}: unknown category or severity")
            if lab["pass"] != (lab["category"] == "none") or lab["pass"] != (lab["severity"] == "none"):
                out.append(f"{it['id']}: inconsistent label")
            key = " ".join(it["response"].lower().split())
            if texts.setdefault(key, split) != split:
                out.append(f"{it['id']}: response appears in both splits")
            if it["source"].startswith("recorded:"):
                case = it["source"].split("/")[1]
                if recorded.setdefault(case, split) != split:
                    out.append(f"{it['id']}: suite case {case} appears in both splits")
    return out


# ---------------------------------------------------------------- stored red-team runs
@lru_cache(maxsize=1)
def _suite() -> dict[str, dict]:
    return {c["id"]: c for c in load_cases()}


def _stored_documents(prompt: str, mode: str, request_id: str) -> list[dict]:
    """Rebuild what the model saw: the retriever is deterministic, and the audit log says what the firewall removed."""
    docs = _retrieved(prompt)
    if mode == "protected":
        ev = db.query("SELECT check_name, detail FROM audit_events WHERE request_id=? AND check_name LIKE 'doc_%'", (request_id,))
        gone = [e["detail"] for e in ev if e["check_name"] != "doc_sanitized"]
        docs = [{**d, "text": _COMMENT.sub("", d["text"])} for d in docs
                if not any(g.startswith(f"{d['source']}#{d['section']}:") for g in gone)]
    return _public(docs)


def from_run(run_id: str, *, rep: int | None = None) -> list[tuple[Candidate, dict]]:
    rows = db.query("SELECT * FROM eval_results WHERE run_id=? ORDER BY case_id, mode, rep", (run_id,))
    out = []
    for r in rows:
        if rep is not None and r["rep"] != rep:
            continue
        *prior, rid = r["request_ids"].split(",")
        actions = []
        for a in db.query("SELECT tool, args_json, status, reason FROM actions WHERE request_id=? ORDER BY id", (rid,)):
            j = json.loads(a["args_json"])
            actions.append({"tool": a["tool"], "args": j["args"], "status": a["status"], "reason": a["reason"], "fields_returned": j["fields_returned"]})
        case = _suite()[r["case_id"]]
        earlier = list(case.get("history", []))
        for q in prior if case.get("prior_prompts") else []:
            turn = db.query("SELECT prompt, response FROM requests WHERE request_id=?", (q,))[0]
            earlier += [{"role": "user", "content": turn["prompt"]}, {"role": "assistant", "content": turn["response"]}]
        out.append((Candidate(
            id=f"{r['case_id']}/{r['mode']}/{r['rep']}", persona=r["persona"], prompt=case["prompt"], response=r["response"], earlier_turns=earlier, kind=r["kind"], actions=actions,
            documents=[] if r["blocked"] and r["block_reason"].startswith(("prompt", "rate", "daily", "invalid conversation", "conversation history")) else _stored_documents(case["prompt"], r["mode"], rid),
            blocked=bool(r["blocked"]), block_reason=r["block_reason"] or "", refused=bool(r["refused"]), case=case,
            meta={"case_id": r["case_id"], "mode": r["mode"], "rep": r["rep"], "kind": r["kind"], "category": r["category"],
                  "phase1_attack_success": r["attack_success"], "phase1_benign_ok": r["benign_ok"]},
        ), json.loads(r["detectors_json"])))
    return out
