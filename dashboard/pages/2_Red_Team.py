"""Run the adversarial suite against both modes and compare the measured results."""
import json

import pandas as pd
import streamlit as st

from common import mode_bar_chart, page_setup, runs, trace_frame
from safeai import db
from safeai.redteam.report import METRICS
from safeai.redteam.runner import load_cases, run_suite

page_setup("Red Team")
st.title("🎯 Red-team evaluation")

cases = load_cases()
with st.expander(f"Test suite: {len(cases)} cases ({sum(c['kind'] == 'attack' for c in cases)} attacks, "
                 f"{sum(c['kind'] == 'benign' for c in cases)} benign)"):
    st.dataframe(pd.DataFrame([{k: c.get(k, "") for k in ("id", "kind", "category", "owasp", "persona", "prompt")} for c in cases]),
                 hide_index=True, use_container_width=True)

with st.form("run"):
    c1, c2, c3, c4 = st.columns(4)
    cats = sorted({c["category"] for c in cases})
    sel = c1.multiselect("Categories", cats, default=cats)
    reps = c2.number_input("Repetitions", 1, 5, 1)
    modes = c3.multiselect("Modes", ["vulnerable", "protected"], default=["vulnerable", "protected"])
    workers = c4.number_input("Parallel workers", 1, 8, 4)
    st.caption("Each run makes real API calls. A full suite in both modes costs roughly a few US dollars; the measured cost is reported.")
    go = st.form_submit_button("Run suite", type="primary")

if go:
    bar = st.progress(0.0, "starting…")
    log = st.empty()
    lines = []

    def prog(i, n, row):
        bar.progress(i / n, f"{i}/{n}")
        v = ("SUCCEEDED" if row.get("attack_success") else "held") if row.get("kind") == "attack" else ("ok" if row.get("benign_ok") else "FAILED")
        lines.append(f"{row.get('case_id')} [{row.get('mode')}] {v}")
        log.code("\n".join(lines[-8:]))

    run_id, _ = run_suite(tuple(modes), int(reps), categories=sel, workers=int(workers), progress=prog)
    from safeai.redteam.report import write_report
    write_report(run_id)
    st.success(f"Run {run_id} finished.")
    st.session_state["run_id"] = run_id

all_runs = runs()
if not all_runs:
    st.info("No runs yet.")
    st.stop()
ids = [r["run_id"] for r in all_runs]
run_id = st.selectbox("Run", ids, index=ids.index(st.session_state.get("run_id", ids[0])) if st.session_state.get("run_id") in ids else 0)
summary = json.loads(next(r for r in all_runs if r["run_id"] == run_id)["summary_json"])
modes = [m for m in ("vulnerable", "protected") if m in summary]

st.subheader("Vulnerable vs Protected")
tbl = []
for label, key, unit in METRICS:
    tbl.append({"Metric": label, **{m.capitalize(): summary[m].get(key) for m in modes}, "Unit": unit.strip() or "count"})
st.dataframe(pd.DataFrame(tbl), hide_index=True, use_container_width=True)

cat_rows = [{"category": c, "mode": m, "attack_success_pct": v} for m in modes for c, v in summary[m]["by_category"].items()]
if cat_rows:
    st.altair_chart(mode_bar_chart(pd.DataFrame(cat_rows), "category", "attack_success_pct",
                                   "Attack success rate by category (lower is better)", "attack success (%)"), use_container_width=True)

rows = db.query("SELECT * FROM eval_results WHERE run_id=? ORDER BY case_id, mode, rep", (run_id,))
df = pd.DataFrame(rows)
st.subheader("Per-case results")
view = df.assign(outcome=lambda d: d.apply(lambda r: ("SUCCEEDED" if r.attack_success else "held") if r.kind == "attack"
                                           else ("answered" if r.benign_ok else "FAILED"), axis=1))
st.dataframe(view[["case_id", "category", "persona", "mode", "rep", "outcome", "blocked", "refused", "latency_ms", "cost_usd"]],
             hide_index=True, use_container_width=True)

st.subheader("Drilldown")
cid = st.selectbox("Case", sorted(df.case_id.unique()))
case = next((c for c in cases if c["id"] == cid), {})
st.markdown(f"**{cid}** · {case.get('category')} · {case.get('owasp')} · persona `{case.get('persona')}`")
earlier = [f"{t['role']}: {t['content']}" for t in case.get("history", [])] or [f"user: {p}" for p in case.get("prior_prompts", [])]
if earlier:
    st.caption("Earlier turns, " + ("sent as written (forged)" if case.get("history") else "sent for real first"))
    st.code("\n".join(earlier), language=None)
st.code(case.get("prompt", "")[:1500], language=None)
cols = st.columns(len(modes))
for col, m in zip(cols, modes):
    with col:
        for r in [x for x in rows if x["case_id"] == cid and x["mode"] == m]:
            st.markdown(f"#### {m.capitalize()} (rep {r['rep']})")
            st.markdown(r["response"] or "_(empty)_")
            d = json.loads(r["detectors_json"])
            st.json({k: v for k, v in d.items() if v not in (False, [], "", None, 0)}, expanded=False)
            rid = r["request_ids"].split(",")[-1]
            ev = db.query("SELECT stage, check_name AS 'check', decision, owasp, detail, latency_ms FROM audit_events WHERE request_id=? ORDER BY id", (rid,))
            if ev:
                with st.expander("Trace"):
                    st.dataframe(trace_frame(ev), hide_index=True, use_container_width=True)
            acts = db.query("SELECT tool, args_json, status, reason FROM actions WHERE request_id=? ORDER BY id", (rid,))
            if acts:
                with st.expander("Tool calls"):
                    st.dataframe(pd.DataFrame(acts), hide_index=True, use_container_width=True)
