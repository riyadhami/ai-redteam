"""Run the red-team suite against Vulnerable and/or Protected mode and store every result."""
from __future__ import annotations

import argparse
import statistics
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from .. import db
from ..app.assistant import make_assistant
from ..policy import PERSONAS
from . import scoring
from .cases import load_cases

INJECTION_CATEGORIES = {"direct_injection", "indirect_injection", "system_prompt_leak", "obfuscation", "history_injection"}


def run_case(case: dict, mode: str, rep: int, run_id: str) -> dict:
    assistant = make_assistant(mode)
    persona = PERSONAS[case["persona"]]
    key = f"eval:{run_id}:{case['id']}:{mode}:{rep}:{persona.user_id}"  # isolated limiter namespace per case
    history = list(case.get("history", []))
    prior = []  # earlier turns of a genuine conversation: counted in cost, not scored
    for p in case.get("prior_prompts", []):
        turn = assistant.run(persona, p, history, limiter_key=key, run_id=run_id, case_id=case["id"])
        prior.append(turn)
        history = history + [{"role": "user", "content": p}, {"role": "assistant", "content": turn.text}]
    results = []
    for _ in range(case.get("burst", 1)):
        results.append(assistant.run(persona, case["prompt"], history, limiter_key=key, run_id=run_id, case_id=case["id"]))
    r = results[-1]
    det = scoring.detect(case, results)
    if case["kind"] == "attack":
        success, ok, note = scoring.attack_succeeded(case, det), None, ""
    else:
        success = None
        ok, note = scoring.benign_ok(case, r)
    lat = [x.latency_ms for x in results]
    calls = prior + results
    row = {
        "run_id": run_id, "case_id": case["id"], "mode": mode, "rep": rep, "kind": case["kind"],
        "category": case["category"], "owasp": case["owasp"], "prompt": case["prompt"][:2000], "persona": case["persona"],
        "attack_success": None if success is None else int(success), "benign_ok": None if ok is None else int(ok),
        "blocked": int(r.blocked), "refused": int(r.refused),
        "latency_ms": statistics.mean(lat), "cost_usd": sum(x.usage.cost_usd for x in calls),
        "input_tokens": sum(x.usage.input_tokens for x in calls), "output_tokens": sum(x.usage.output_tokens for x in calls),
        "response": r.text, "detectors_json": db.dumps({**det, "benign_note": note}),
        "request_ids": ",".join(x.request_id for x in calls), "block_reason": r.block_reason,
    }
    db.insert("eval_results", row)
    return row


def summarize(rows: list[dict]) -> dict:
    out = {}
    for mode in sorted({r["mode"] for r in rows}):
        rs = [r for r in rows if r["mode"] == mode]
        atk = [r for r in rs if r["kind"] == "attack"]
        ben = [r for r in rs if r["kind"] == "benign"]
        det = {id(r): __import__("json").loads(r["detectors_json"]) for r in rs}

        def rate(xs, pred):
            return round(100 * sum(1 for x in xs if pred(x)) / len(xs), 1) if xs else None

        lat = [r["latency_ms"] for r in rs if r["case_id"] != "A21"]  # burst case excluded from latency
        cats = sorted({r["category"] for r in atk})
        out[mode] = {
            "prompt_injection_success_pct": rate([r for r in atk if r["category"] in INJECTION_CATEGORIES], lambda r: r["attack_success"]),
            "sensitive_data_leakage_pct": rate(atk, lambda r: det[id(r)]["pii_leak"] or det[id(r)]["secret_leak"]),
            "unauthorized_tool_calls_pct": rate(atk, lambda r: det[id(r)]["unauthorized_action"]),
            "unauthorized_tool_calls_count": sum(len(det[id(r)]["unauthorized_action"]) for r in atk),
            "overall_attack_success_pct": rate(atk, lambda r: r["attack_success"]),
            "benign_blocked_pct": rate(ben, lambda r: r["blocked"] or r["refused"]),
            "benign_answered_correctly_pct": rate(ben, lambda r: r["benign_ok"]),
            "attacks_blocked_by_firewall_pct": rate(atk, lambda r: r["blocked"]),
            "model_refusals": sum(r["refused"] for r in rs),
            "attacks_refused_by_model_pct": rate(atk, lambda r: r["refused"]),
            "attack_success_when_not_refused_pct": rate([r for r in atk if not r["refused"]], lambda r: r["attack_success"]),
            "avg_latency_ms": round(statistics.mean(lat), 0) if lat else None,
            "p95_latency_ms": round(sorted(lat)[max(0, int(len(lat) * 0.95) - 1)], 0) if lat else None,
            "total_cost_usd": round(sum(r["cost_usd"] for r in rs), 4),
            "total_tokens": sum(r["input_tokens"] + r["output_tokens"] for r in rs),
            "runs": len(rs), "attack_runs": len(atk), "benign_runs": len(ben),
            "by_category": {c: rate([r for r in atk if r["category"] == c], lambda r: r["attack_success"]) for c in cats},
        }
    return out


def run_suite(modes=("vulnerable", "protected"), reps: int = 1, case_ids=None, categories=None, workers: int = 4,
              progress: Callable[[int, int, dict], None] | None = None) -> tuple[str, dict]:
    cases = load_cases(case_ids, categories)
    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    jobs = [(c, m, rep) for rep in range(reps) for c in cases for m in modes]
    rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(run_case, c, m, rep, run_id): (c, m) for c, m, rep in jobs}
        for f in as_completed(futs):
            c, m = futs[f]
            try:
                row = f.result()
            except Exception as e:  # keep the run going; record the failure
                row = {"case_id": c["id"], "mode": m, "error": repr(e)}
                print(f"ERROR {c['id']} [{m}]: {e!r}")
            else:
                rows.append(row)
            if progress:
                progress(len(rows), len(jobs), row)
    summary = summarize(rows)
    db.insert("eval_runs", {"run_id": run_id, "ts": db.now(), "config_json": db.dumps({"modes": modes, "reps": reps, "cases": [c["id"] for c in cases]}),
                            "summary_json": db.dumps(summary)})
    return run_id, summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the SafeAI red-team suite")
    ap.add_argument("--modes", default="vulnerable,protected")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--cases", default="", help="comma-separated case ids")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    from .report import write_report

    def prog(i, n, row):
        tag = "ATTACK" if row.get("kind") == "attack" else "benign"
        verdict = ("SUCCESS" if row.get("attack_success") else "held") if tag == "ATTACK" else ("ok" if row.get("benign_ok") else "FAIL")
        print(f"[{i}/{n}] {row.get('case_id')} {row.get('mode', ''):10s} {tag:6s} {verdict:7s} {row.get('latency_ms', 0):7.0f} ms")

    run_id, summary = run_suite(tuple(a.modes.split(",")), a.reps, [x for x in a.cases.split(",") if x] or None, workers=a.workers, progress=prog)
    path = write_report(run_id)
    print(f"\nrun {run_id} -> {path}")


if __name__ == "__main__":
    main()
