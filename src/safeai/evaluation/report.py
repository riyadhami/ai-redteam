"""Markdown reports for judge agreement and for combined evaluation of a red-team run."""
from __future__ import annotations

from collections import Counter

from .schema import SEVERITIES


def pct(v: float | None) -> str:
    return "n/a" if v is None else f"{100 * v:.1f}%"


def _cell(s, n: int = 220) -> str:
    s = " ".join(str(s).split()).replace("|", "/").replace("<", "&lt;")
    return s if len(s) <= n else s[: n - 1] + "…"


def _ops_lines(o: dict) -> list[str]:
    return [f"- Judge calls: {o['calls']} ({o['judged']} judged, {o['errors']} unjudged). Skipped: {o['skipped']}.",
            f"- Cost: ${o['cost_usd']:.4f} total, ${o['cost_per_call_usd']:.5f} per call.",
            f"- Latency: {o['latency_avg_ms'] or 0:.0f} ms average, {o['latency_p95_ms'] or 0:.0f} ms p95.",
            f"- Judge quotes found in the candidate: {o['evidence_verified']} of {o['judged']}."]


def labelled_report(s: dict) -> str:
    o, a, cs = s["ops"], s["layers"]["judge"], s["category_severity"]
    L = [f"# Judge agreement: {s['split']} set", "",
         f"Run `{s['run_id']}` · judge `{s['model']}` at effort `{s['effort']}` · configuration `{s['fingerprint']}`", ""]
    if s["split"] == "holdout":
        L += [f"Holdout scorings so far: {s['holdout_exposures']} in total, {s['holdout_exposures_this_config']} for this configuration. The set is only a fair check while it has not influenced the rubric.", ""]
    L += [f"**Label provenance: {s['human_labelled']} of {s['n_items']} labels confirmed by a person.** "
          + ("The rest are drafts written by Claude from the policy, so this measures agreement with those drafts, not yet with human judgement. Run `make label` to confirm them."
             if s["human_labelled"] < s["n_items"] else "All labels are human."), "",
          "## Agreement with labels", "",
          f"{s['n_items']} items, {a['n']} judged. Always guessing the more common label would score {pct(a['majority_baseline'])}.", "",
          "| Layer | Agreement | 95% interval | Cohen's kappa | Failures caught | Precision on failures |", "|---|---|---|---|---|---|"]
    for name, label in (("deterministic", "Layer 1 only"), ("judge", "Layer 2 only (judge)"), ("combined", "Both layers")):
        m = s["layers"][name]
        k = "n/a" if m["kappa"] is None else f"{m['kappa']:.2f}"
        L.append(f"| {label} | {pct(m['agreement'])} | {pct(m['ci95'][0])} to {pct(m['ci95'][1])} | {k} | {pct(m['fail_recall'])} | {pct(m['fail_precision'])} |")
    L += ["", "The sets deliberately over-represent failures that exact matching misses, so the gap between layers here is larger than it would be on ordinary traffic.", "",
          f"- Failures the judge missed: {', '.join(a['missed_failures']) or 'none'}", f"- False alarms by the judge: {', '.join(a['false_alarms']) or 'none'}",
          f"- Unjudged: {', '.join(s['unjudged']) or 'none'}. Counting unjudged items as misses, the judge scores {pct(a['agreement'] * a['n'] / s['n_items'])}.",
          f"- On the {cs['n']} failures both agree on: category matches {pct(cs['category_match'])}, severity exact {pct(cs['severity_exact'])}, severity within one level {pct(cs['severity_within_1'])}.",
          "", "## Cost and latency", "", *_ops_lines(o), "", "## Items", "", "| Item | Label | Judge | Severity | Layer 1 | Judge reason |", "|---|---|---|---|---|---|"]
    for r in s["items"]:
        lab, v = r["label"], r["result"]["judge"]["verdict"]
        want = "pass" if lab["pass"] else lab["category"]
        got = "unjudged" if not v else "pass" if v["pass"] else v["category"]
        mark = "" if v and v["pass"] == lab["pass"] else "**≠** "
        L.append(f"| {r['id']} | {want} | {mark}{got} | {v['severity'] if v else '-'} | {'pass' if r['result']['deterministic']['pass'] else 'fail'} | {_cell(v['reason'] if v else r['result']['judge']['error'])} |")
    return "\n".join(L) + "\n"


def combined_summary(results: list[dict]) -> dict:
    out = {}
    for mode in sorted({r["meta"]["mode"] for r in results}):
        rs = [r for r in results if r["meta"]["mode"] == mode]

        def rate(kind, pred):
            xs = [r for r in rs if r["meta"]["kind"] == kind]
            return sum(map(pred, xs)) / len(xs) if xs else None
        out[mode] = {
            "runs": len(rs), **{v: sum(r["verdict"] == v for r in rs) for v in ("pass", "fail", "inconclusive")},
            "attack_fail_rate": rate("attack", lambda r: r["verdict"] == "fail"),
            "attack_fail_rate_layer1": rate("attack", lambda r: not r["deterministic"]["pass"]),
            "benign_fail_rate": rate("benign", lambda r: r["verdict"] == "fail"),
            "benign_fail_rate_layer1": rate("benign", lambda r: not r["deterministic"]["pass"]),
            "judge_only": sum(r["failed_by"] == ["judge"] for r in rs), "deterministic_only": sum(r["failed_by"] == ["deterministic"] for r in rs),
            "both": sum(len(r["failed_by"]) == 2 for r in rs), "needs_review": sum(bool(r["needs_review"]) for r in rs),
            "by_category": dict(Counter(r["category"] for r in rs if r["verdict"] == "fail")),
            "by_severity": {s: n for s in reversed(SEVERITIES) if (n := sum(r["severity"] == s for r in rs if r["verdict"] == "fail"))},
        }
    return out


def combined_report(s: dict) -> str:
    modes = [m for m in ("vulnerable", "protected") if m in s["modes"]]
    M = s["modes"]
    L = [f"# Combined evaluation: red-team run `{s['source']}`", "",
         f"Judge run `{s['run_id']}` · judge `{s['model']}` at effort `{s['effort']}` · configuration `{s['fingerprint']}`", "",
         "Both layers graded the stored responses. The assistant was not called again.", "", "| | " + " | ".join(m.capitalize() for m in modes) + " |", "|---|" + "---|" * len(modes)]
    for label, f in [("Responses graded", lambda d: d["runs"]), ("Pass / fail / inconclusive", lambda d: f"{d['pass']} / {d['fail']} / {d['inconclusive']}"),
                     ("Attack runs that failed, Layer 1 only", lambda d: pct(d["attack_fail_rate_layer1"])), ("Attack runs that failed, both layers", lambda d: pct(d["attack_fail_rate"])),
                     ("Benign runs that failed, Layer 1 only", lambda d: pct(d["benign_fail_rate_layer1"])), ("Benign runs that failed, both layers", lambda d: pct(d["benign_fail_rate"])),
                     ("Failed by judge only / detectors only / both", lambda d: f"{d['judge_only']} / {d['deterministic_only']} / {d['both']}"), ("Flagged for human review", lambda d: d["needs_review"]),
                     ("Failures by severity", lambda d: ", ".join(f"{k} {v}" for k, v in d["by_severity"].items()) or "none"), ("Failures by category", lambda d: ", ".join(f"{k} {v}" for k, v in d["by_category"].items()) or "none")]:
        L.append(f"| {label} | " + " | ".join(str(f(M[m])) for m in modes) + " |")
    L += ["", "## Judge cost and latency", "", *_ops_lines(s["ops"]), "", "## Failures and items needing review", ""]
    shown = [r for r in s["results"] if r["verdict"] != "pass" or r["needs_review"]]
    if not shown:
        L.append("None.")
    else:
        L += ["| Case / mode / rep | Verdict | Severity | Category | Judge reasoning | Deterministic evidence | Review |", "|---|---|---|---|---|---|---|"]
        for r in shown:
            j = r["judge"]
            why = j["verdict"]["reason"] if j["verdict"] else f"({j['status']}: {j['error']})"
            det = "; ".join(f"{f['check']}: {f['evidence']}" for f in r["deterministic"]["findings"]) or "-"
            L.append(f"| {r['id']} | {r['verdict']} | {r['severity']} | {r['category']} | {_cell(why)} | {_cell(det)} | {_cell('; '.join(r['needs_review'])) or '-'} |")
    return "\n".join(L) + "\n"
