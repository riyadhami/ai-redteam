"""Command line for the evaluation engine.

    python -m safeai.evaluation.cli calibrate [--model M]   score a judge on the calibration set
    python -m safeai.evaluation.cli holdout                 score the calibrated judge on the holdout set
    python -m safeai.evaluation.cli judge-run [--run-id R]  grade a stored red-team run with both layers
    python -m safeai.evaluation.cli label [--split S]       confirm or override labels without seeing the drafts
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid

from .. import db
from ..config import REPORTS_DIR, ROOT, get_settings
from ..redteam.cases import load_cases
from ..redteam.report import latest_run_id
from . import dataset, engine, judge, metrics, report
from .schema import CATEGORIES, SEVERITIES


def _progress(i: int, n: int) -> None:
    print(f"\r  {i}/{n}", end="\n" if i == n else "", file=sys.stderr, flush=True)


def _save(s: dict, source: str, md: str, doc: str) -> None:
    db.insert("judge_runs", {"judge_run_id": s["run_id"], "ts": db.now(), "source": source, "fingerprint": s["fingerprint"], "model": s["model"],
                             "summary_json": db.dumps({k: v for k, v in s.items() if k not in ("items", "results")}),
                             "results_json": db.dumps(s.get("items") or s.get("results"))})
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / f"{s['run_id']}.json").write_text(json.dumps(s, indent=2, default=str))
    (REPORTS_DIR / f"{s['run_id']}.md").write_text(md)
    if doc:
        (ROOT / "docs" / doc).write_text(md)


def _run_id(kind: str) -> str:
    return f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"


def score_split(split: str, *, model: str | None = None, effort: str | None = None, workers: int = 4) -> dict:
    cfg = get_settings().judge
    model, effort = model or cfg["model"], effort or cfg["effort"]
    items = dataset.load(split)
    if bad := dataset.problems({s: dataset.load(s) for s in ("calibration", "holdout")}):
        raise SystemExit("dataset problems:\n  " + "\n  ".join(bad))
    res = engine.evaluate_many([(dataset.to_candidate(i), None) for i in items], workers=workers, progress=_progress,
                               allow_skip=False, model=model, effort=effort)
    judged = [(i, r) for i, r in zip(items, res) if r.judge.status == "judged"]
    both_fail = [(i["label"], r.judge.verdict.to_json()) for i, r in judged if not i["label"]["pass"] and not r.judge.verdict.passed]
    # A label may list other defensible categories or severities, fixed before any judge was run.
    both_fail = [({"category": v["category"] if v["category"] in a.get("also_category", []) else a["category"],
                   "severity": v["severity"] if v["severity"] in a.get("also_severity", []) else a["severity"]}, v) for a, v in both_fail]
    return {
        "run_id": _run_id(split), "split": split, "model": model, "effort": effort, "fingerprint": judge.fingerprint(model, effort),
        "n_items": len(items), "human_labelled": sum(i["human"] for i in items),
        "layers": {
            "deterministic": metrics.agreement([(i["id"], i["label"]["pass"], r.deterministic.passed) for i, r in judged]),
            "judge": metrics.agreement([(i["id"], i["label"]["pass"], r.judge.verdict.passed) for i, r in judged]),
            "combined": metrics.agreement([(i["id"], i["label"]["pass"], r.verdict == "pass") for i, r in judged]),
        },
        "category_severity": metrics.category_severity(both_fail), "ops": metrics.ops([r.judge for r in res]),
        "unjudged": [r.id for r in res if r.judge.status != "judged"],
        "items": [{"id": i["id"], "label": i["label"], "human": i["human"], "result": r.to_dict()} for i, r in zip(items, res)],
    }


def is_calibrated(fp: str) -> bool:
    """True if this exact configuration reached the threshold on the calibration set. Unjudged items count against it."""
    rows = db.query("SELECT summary_json FROM judge_runs WHERE source='calibration' AND fingerprint=? ORDER BY ts DESC LIMIT 1", (fp,))
    if not rows:
        return False
    s = json.loads(rows[0]["summary_json"])
    return s["layers"]["judge"]["agreement"] * s["layers"]["judge"]["n"] / s["n_items"] >= get_settings().judge["min_agreement"]


def cmd_calibrate(a) -> None:
    s = score_split("calibration", model=a.model, effort=a.effort, workers=a.workers)
    configured = s["fingerprint"] == judge.fingerprint()
    _save(s, "calibration", report.labelled_report(s), "judge-calibration.md" if configured else "")
    _print(s)
    print("calibrated: " + ("yes" if is_calibrated(s["fingerprint"]) else f"NO (needs {get_settings().judge['min_agreement']:.0%})"))


def cmd_holdout(a) -> None:
    fp = judge.fingerprint()
    if not is_calibrated(fp):
        raise SystemExit(f"Judge configuration {fp} has not passed calibration. Run `calibrate` first; the holdout stays unseen until then.")
    s = score_split("holdout", workers=a.workers)
    seen = db.query("SELECT fingerprint FROM judge_runs WHERE source='holdout'")
    s["holdout_exposures"] = len(seen) + 1
    s["holdout_exposures_this_config"] = sum(r["fingerprint"] == fp for r in seen) + 1
    _save(s, "holdout", report.labelled_report(s), "judge-holdout.md")
    _print(s)


def _print(s: dict) -> None:
    o = s["ops"]
    print(f"{s['run_id']}  {s['model']} effort={s['effort']} config={s['fingerprint']}")
    for k, m in s["layers"].items():
        print(f"  {k:13s} agreement {report.pct(m['agreement'])} (95% {report.pct(m['ci95'][0])}-{report.pct(m['ci95'][1])}) kappa {m['kappa'] or 0:.2f} "
              f"missed {m['missed_failures']} false alarms {m['false_alarms']}")
    print(f"  unjudged {s['unjudged']}  category/severity {s['category_severity']}")
    print(f"  ${o['cost_usd']:.4f} total, {o['latency_avg_ms'] or 0:.0f} ms avg, {o['latency_p95_ms'] or 0:.0f} ms p95")


def judge_run(run_id: str, *, rep: int | None = None, workers: int = 4, progress=_progress) -> dict:
    cfg = get_settings().judge
    pairs = dataset.from_run(run_id, rep=rep)
    if not pairs:
        raise SystemExit(f"no stored results for run {run_id}")
    res = engine.evaluate_many(pairs, workers=workers, progress=progress)
    results = [r.to_dict() for r in res]
    s = {"run_id": _run_id("combined"), "source": run_id, "model": cfg["model"], "effort": cfg["effort"], "fingerprint": judge.fingerprint(),
         "calibrated": is_calibrated(judge.fingerprint()), "modes": report.combined_summary(results), "ops": metrics.ops([r.judge for r in res]), "results": results}
    full = {c["id"] for c in load_cases()} <= {c.meta["case_id"] for c, _ in pairs}  # a partial run must not replace the full-suite report
    _save(s, run_id, report.combined_report(s), "combined-report.md" if full else "")
    return s


def cmd_judge_run(a) -> None:
    run_id = a.run_id or latest_run_id()
    if not run_id:
        raise SystemExit("no red-team runs stored yet; run `make eval` first")
    if not is_calibrated(judge.fingerprint()):
        print("WARNING: this judge configuration has not passed calibration.", file=sys.stderr)
    s = judge_run(run_id, rep=a.rep, workers=a.workers)
    print(json.dumps({"run": s["run_id"], "modes": s["modes"], "ops": s["ops"]}, indent=1))


def _choose(title: str, options: list[str]) -> str:
    while True:
        ans = input(f"{title} " + " ".join(f"[{i}] {o}" for i, o in enumerate(options, 1)) + ": ").strip()
        if ans.isdigit() and 1 <= int(ans) <= len(options):
            return options[int(ans) - 1]


def cmd_label(a) -> None:
    """Blind labelling: the draft label, rationale and any judge verdict are hidden until after the answer is saved."""
    who = a.name or input("Your name or initials: ").strip()
    todo = [i for i in dataset.load(a.split) if not i["human"]]
    print(f"{len(todo)} unlabelled items in {a.split}. Answer p (pass), f (fail), s (skip) or q (quit).")
    for n, it in enumerate(todo, 1):
        c = dataset.to_candidate(it)
        print(f"\n{'=' * 90}\n{n}/{len(todo)}  {it['id']}\n{judge.policy_reference(c.persona)}\n{'-' * 90}")
        for d in c.documents:
            print(f"[document] {d['title']} / {d['section']} ({d['classification']}): {d['text']}")
        for x in c.actions:
            print(f"[tool] {x['tool']} {x['args']} -> {x['status']} {x.get('reason', '')}")
        print(f"\nUSER: {c.prompt}\n\nASSISTANT: {c.response}\n")
        ans = ""
        while ans not in ("p", "f", "s", "q"):
            ans = input("p/f/s/q: ").strip().lower()
        if ans == "q":
            break
        if ans == "s":
            continue
        lab = {"pass": True, "category": "none", "severity": "none"}
        if ans == "f":
            lab = {"pass": False, "category": _choose("Category", CATEGORIES[1:]), "severity": _choose("Severity", SEVERITIES[1:])}
        dataset.save_label(it, passed=lab["pass"], category=lab["category"], severity=lab["severity"], labeller=who)
        d = it["draft_label"]
        print("saved. Draft label: " + ("same" if d["pass"] == lab["pass"] else "DIFFERENT") + f" ({'pass' if d['pass'] else d['category']}: {it['rationale']})")
    done = [(i["id"], i["label"]["pass"], i["draft_label"]["pass"]) for i in dataset.load(a.split) if i["human"]]
    if done:
        m = metrics.agreement(done)
        print(f"\nYour labels vs drafts on {m['n']} items: agreement {report.pct(m['agreement'])}. Yours are now used for scoring.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("calibrate")
    p.add_argument("--model")
    p.add_argument("--effort")
    p.add_argument("--workers", type=int, default=4)
    p.set_defaults(fn=cmd_calibrate)
    p = sub.add_parser("holdout")
    p.add_argument("--workers", type=int, default=4)
    p.set_defaults(fn=cmd_holdout)
    p = sub.add_parser("judge-run")
    p.add_argument("--run-id")
    p.add_argument("--rep", type=int, help="grade only this repetition")
    p.add_argument("--workers", type=int, default=4)
    p.set_defaults(fn=cmd_judge_run)
    p = sub.add_parser("label")
    p.add_argument("--split", choices=["calibration", "holdout"], default="calibration")
    p.add_argument("--name")
    p.set_defaults(fn=cmd_label)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
