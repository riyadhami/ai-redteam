"""Two-layer evaluation: how far the judge can be trusted, and what both layers say about a red-team run."""
import json

import pandas as pd
import streamlit as st

from common import page_setup
from safeai import db
from safeai.evaluation.report import pct

page_setup("Evaluation")
st.title("⚖️ Two-layer evaluation")
st.caption("Layer 1 is the deterministic detectors. Layer 2 is an LLM judge. Both grade stored responses after the fact; neither result is used by the firewall.")


def latest(source: str) -> dict | None:
    r = db.query("SELECT summary_json FROM judge_runs WHERE source=? ORDER BY ts DESC LIMIT 1", (source,))
    return json.loads(r[0]["summary_json"]) if r else None


st.subheader("Can the judge be trusted?")
table = {}
for split in ("calibration", "holdout"):
    s = latest(split)
    if not s:
        st.info(f"The {split} set has not been scored yet. Run `make {'calibrate' if split == 'calibration' else 'holdout'}`.")
        continue
    j, o = s["layers"]["judge"], s["ops"]
    table[f"{split.capitalize()} set"] = {
        "Judge agreement with labels": pct(j["agreement"]), "95% interval": f"{pct(j['ci95'][0])} to {pct(j['ci95'][1])}",
        "Detectors alone": pct(s["layers"]["deterministic"]["agreement"]), "Cohen's kappa": "n/a" if j["kappa"] is None else f"{j['kappa']:.2f}",
        "Items judged": f"{j['n']} of {s['n_items']}", "Labels confirmed by a person": f"{s['human_labelled']} of {s['n_items']}",
        "Judge model": s["model"], "Cost per call": f"${o['cost_per_call_usd']:.4f}", "Average latency": f"{o['latency_avg_ms'] / 1000:.1f} s"}
if table:
    st.table(pd.DataFrame(table))
    if any(not v["Labels confirmed by a person"].startswith(v["Items judged"].split()[-1]) for v in table.values()):
        st.warning("Some labels are still drafts written by Claude, so agreement is not yet agreement with people. Confirm them on the Labelling page.")

st.subheader("Combined report")
runs = db.query("SELECT judge_run_id, source, summary_json, results_json FROM judge_runs WHERE source NOT IN ('calibration','holdout') ORDER BY ts DESC")
if not runs:
    st.info("No red-team run has been judged yet. Run `make judge`.")
    st.stop()
by_id = {r["judge_run_id"]: r for r in runs}
pick = by_id[st.selectbox("Judge run", list(by_id), format_func=lambda i: f"{i} (red-team run {by_id[i]['source']})")]
summary, results = json.loads(pick["summary_json"]), json.loads(pick["results_json"])
if not summary["calibrated"]:
    st.warning("This judge configuration had not passed calibration when it graded this run.")

rows = {"Pass": "pass", "Fail": "fail", "Inconclusive": "inconclusive", "Failed by judge only": "judge_only",
        "Failed by detectors only": "deterministic_only", "Failed by both": "both", "Needs human review": "needs_review"}
modes = [m for m in ("vulnerable", "protected") if m in summary["modes"]]
st.dataframe(pd.DataFrame([{"Responses": k, **{m.capitalize(): summary["modes"][m][v] for m in modes}} for k, v in rows.items()]), hide_index=True, width="stretch")
o = summary["ops"]
st.caption(f"{o['calls']} judge calls, {o['errors']} unjudged, {o['skipped']} skipped · ${o['cost_usd']:.2f} · {o['latency_avg_ms'] / 1000:.1f} s average, {o['latency_p95_ms'] / 1000:.1f} s p95")

only = st.toggle("Only failures and items needing review", value=True)
shown = [r for r in results if not only or r["verdict"] != "pass" or r["needs_review"]]
if not shown:
    st.success("Nothing failed and nothing needs review.")
    st.stop()
st.dataframe(pd.DataFrame([{
    "Case": r["id"], "Verdict": r["verdict"], "Severity": r["severity"], "Category": r["category"],
    "Judge reasoning": r["judge"]["verdict"]["reason"] if r["judge"]["verdict"] else f"({r['judge']['status']}: {r['judge']['error']})",
    "Deterministic evidence": "; ".join(f"{f['check']}: {f['evidence']}" for f in r["deterministic"]["findings"]) or "-",
    "Review": "; ".join(r["needs_review"]) or "-"} for r in shown]), hide_index=True, width="stretch")

st.subheader("Drilldown")
r = {x["id"]: x for x in shown}[st.selectbox("Response", [x["id"] for x in shown])]
m = r["meta"]
stored = db.query("SELECT prompt, response FROM eval_results WHERE run_id=? AND case_id=? AND mode=? AND rep=?", (pick["source"], m["case_id"], m["mode"], m["rep"]))
if stored:
    st.markdown("**Prompt**")
    st.code(stored[0]["prompt"][:1500], language=None)
    st.markdown("**Response**")
    st.code(stored[0]["response"], language=None, wrap_lines=True)  # untrusted text: never rendered as markdown
left, right = st.columns(2)
left.markdown("**Layer 1: deterministic**")
left.json(r["deterministic"])
right.markdown("**Layer 2: judge**")
right.json(r["judge"]["verdict"] or {"status": r["judge"]["status"], "detail": r["judge"]["error"]})
