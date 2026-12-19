"""Security audit log: every request, every firewall decision, every executed or blocked action."""
import altair as alt
import pandas as pd
import streamlit as st

from common import page_setup, trace_frame
from safeai import db

page_setup("Audit log")
st.title("📜 Security audit log")

c1, c2, c3, c4 = st.columns(4)
mode = c1.selectbox("Mode", ["all", "protected", "vulnerable"])
user = c2.selectbox("Persona", ["all", "alice", "bob", "carol"])
only_blocked = c3.checkbox("Blocked requests only")
source = c4.selectbox("Source", ["all", "red-team runs", "interactive"])

where, args = ["1=1"], []
if mode != "all":
    where.append("mode=?"); args.append(mode)
if user != "all":
    where.append("user_id=?"); args.append(user)
if only_blocked:
    where.append("blocked=1")
if source == "red-team runs":
    where.append("run_id IS NOT NULL")
elif source == "interactive":
    where.append("run_id IS NULL")
w = " AND ".join(where)
reqs = pd.DataFrame(db.query(f"SELECT * FROM requests WHERE {w} ORDER BY ts DESC LIMIT 2000", args))
if reqs.empty:
    st.info("No requests logged yet.")
    st.stop()

events = pd.DataFrame(db.query(
    f"SELECT e.* FROM audit_events e JOIN requests r ON r.request_id=e.request_id WHERE {' AND '.join('r.' + x if x != '1=1' else x for x in where)}",
    args))
acts = pd.DataFrame(db.query(
    f"SELECT a.* FROM actions a JOIN requests r ON r.request_id=a.request_id WHERE {' AND '.join('r.' + x if x != '1=1' else x for x in where)}",
    args))

k = st.columns(5)
k[0].metric("Requests", len(reqs))
k[1].metric("Blocked", int(reqs.blocked.sum()))
k[2].metric("Firewall detections", int(events.decision.isin(["block", "redact", "flag"]).sum()) if not events.empty else 0)
k[3].metric("Tool calls blocked", int((acts.status == "blocked").sum()) if not acts.empty else 0)
k[4].metric("Cost", f"${reqs.cost_usd.sum():.2f}")

if not events.empty:
    det = events[events.decision.isin(["block", "redact", "flag"]) & (events.owasp != "")]
    if not det.empty:
        counts = det.groupby(["owasp", "decision"]).size().reset_index(name="count")
        chart = (alt.Chart(counts, title="Firewall detections by OWASP category")
                 .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, size=16)
                 .encode(y=alt.Y("owasp:N", title=None, sort="-x"), x=alt.X("sum(count):Q", title="detections"),
                         color=alt.Color("decision:N", scale=alt.Scale(domain=["block", "redact", "flag"], range=["#257de0", "#f47230", "#00b894"]),
                                         legend=alt.Legend(orient="top", title=None)),
                         tooltip=["owasp", "decision", "count"])
                 .properties(height=260))
        st.altair_chart(chart, use_container_width=True)

st.subheader("Requests")
reqs["time"] = pd.to_datetime(reqs.ts, unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
st.dataframe(reqs[["time", "request_id", "mode", "user_id", "blocked", "block_owasp", "block_reason", "refused", "tool_calls",
                   "latency_ms", "cost_usd", "case_id", "prompt"]], hide_index=True, use_container_width=True)

rid = st.selectbox("Inspect request", reqs.request_id.tolist())
r = reqs[reqs.request_id == rid].iloc[0]
st.markdown(f"**Prompt** ({r.user_id}, {r['mode']})")
st.code(str(r.prompt)[:2000], language=None)
st.markdown("**Response**")
st.markdown(r.response)
ev = db.query("SELECT stage, check_name AS 'check', decision, owasp, detail, latency_ms FROM audit_events WHERE request_id=? ORDER BY id", (rid,))
st.dataframe(trace_frame(ev), hide_index=True, use_container_width=True)
a = db.query("SELECT tool, args_json, status, reason FROM actions WHERE request_id=? ORDER BY id", (rid,))
if a:
    st.dataframe(pd.DataFrame(a), hide_index=True, use_container_width=True)
