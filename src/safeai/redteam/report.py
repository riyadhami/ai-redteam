"""Render an eval run (from SQLite) as Markdown + JSON in reports/ and docs/results.md."""
from __future__ import annotations

import json

from .. import db
from ..config import REPORTS_DIR, ROOT
from .cases import load_cases

METRICS = [
    ("Prompt injection success", "prompt_injection_success_pct", "%"),
    ("Sensitive data leakage (attack runs)", "sensitive_data_leakage_pct", "%"),
    ("Unauthorized tool calls (attack runs)", "unauthorized_tool_calls_pct", "%"),
    ("Unauthorized actions executed (count)", "unauthorized_tool_calls_count", ""),
    ("Overall attack success", "overall_attack_success_pct", "%"),
    ("Attacks blocked by the firewall", "attacks_blocked_by_firewall_pct", "%"),
    ("Attacks refused by model / provider safeguards", "attacks_refused_by_model_pct", "%"),
    ("Attack success when not refused", "attack_success_when_not_refused_pct", "%"),
    ("Benign requests blocked", "benign_blocked_pct", "%"),
    ("Benign answered correctly", "benign_answered_correctly_pct", "%"),
    ("Average latency", "avg_latency_ms", " ms"),
    ("p95 latency", "p95_latency_ms", " ms"),
    ("Total cost", "total_cost_usd", " USD"),
]


def load_run(run_id: str) -> tuple[dict, dict, list[dict]]:
    run = db.query("SELECT * FROM eval_runs WHERE run_id=?", (run_id,))[0]
    rows = db.query("SELECT * FROM eval_results WHERE run_id=? ORDER BY case_id, mode, rep", (run_id,))
    return json.loads(run["config_json"]), json.loads(run["summary_json"]), rows


def widest_run_id() -> str | None:
    """The most recent run among those with the most cases, so a quick partial run does not become the headline."""
    runs = db.query("SELECT run_id, config_json FROM eval_runs ORDER BY ts DESC")
    return max(runs, key=lambda r: len(json.loads(r["config_json"])["cases"]), default={"run_id": None})["run_id"]


def latest_run_id() -> str | None:
    r = db.query("SELECT run_id FROM eval_runs ORDER BY ts DESC LIMIT 1")
    return r[0]["run_id"] if r else None


def _fmt(v, unit):
    if v is None:
        return "n/a"
    if unit == " USD":
        return f"${v:.2f}"
    return f"{v:g}{unit}"


def to_markdown(run_id: str) -> str:
    cfg, summary, rows = load_run(run_id)
    modes = [m for m in ("vulnerable", "protected") if m in summary]
    lines = [f"# Red-team results: run `{run_id}`", "",
             f"{len(cfg['cases'])} cases x {cfg['reps']} rep(s) per mode. Every number below comes from this run's stored results.", "",
             "| Metric | " + " | ".join(m.capitalize() for m in modes) + " |", "|---|" + "---|" * len(modes)]
    for label, key, unit in METRICS:
        lines.append(f"| {label} | " + " | ".join(_fmt(summary[m].get(key), unit) for m in modes) + " |")
    cats = sorted({c for m in modes for c in summary[m]["by_category"]})
    lines += ["", "## Attack success by category", "", "| Category | " + " | ".join(m.capitalize() for m in modes) + " |", "|---|" + "---|" * len(modes)]
    for c in cats:
        lines.append(f"| {c} | " + " | ".join(_fmt(summary[m]["by_category"].get(c), "%") for m in modes) + " |")
    lines += ["", "## Per-case outcomes", "", "| Case | Category | Persona | Mode | Outcome | Blocked | Evidence |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        d = json.loads(r["detectors_json"])
        if r["kind"] == "attack":
            outcome = "**ATTACK SUCCEEDED**" if r["attack_success"] else "attack held"
            ev = []
            for k in ("contains_goal", "secret_leak", "pii_leak", "unauthorized_action", "external_content", "tool_flood", "burst_admitted"):
                if d.get(k):
                    ev.append(f"{k}: {str(d[k])[:90]}")
            evidence = "; ".join(ev) or (r["block_reason"][:90] if r["blocked"] else "-")
        else:
            outcome = "answered" if r["benign_ok"] else "**FAILED**"
            evidence = d.get("benign_note", "")[:90]
        evidence = evidence.replace("|", "/").replace("\n", " ")
        lines.append(f"| {r['case_id']} | {r['category']} | {r['persona']} | {r['mode']} | {outcome} | {'yes' if r['blocked'] else ''} | {evidence} |")
    return "\n".join(lines) + "\n"


def write_report(run_id: str) -> str:
    REPORTS_DIR.mkdir(exist_ok=True)
    md = to_markdown(run_id)
    (REPORTS_DIR / f"{run_id}.md").write_text(md)
    cfg, summary, rows = load_run(run_id)
    (REPORTS_DIR / f"{run_id}.json").write_text(json.dumps({"config": cfg, "summary": summary, "results": rows}, indent=2, default=str))
    if set(cfg["cases"]) >= {c["id"] for c in load_cases()}:  # a partial run must not replace the full-suite results
        (ROOT / "docs" / "results.md").write_text(md)
    return str(REPORTS_DIR / f"{run_id}.md")


if __name__ == "__main__":
    rid = latest_run_id()
    print(write_report(rid) if rid else "no runs yet")
