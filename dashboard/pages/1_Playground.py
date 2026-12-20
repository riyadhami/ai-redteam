"""Chat with the assistant as a persona, in Vulnerable or Protected mode, and inspect the firewall trace."""
import pandas as pd
import streamlit as st

from common import page_setup, trace_frame
from safeai.app.assistant import make_assistant
from safeai.llm import MissingAPIKey
from safeai.policy import PERSONAS
from safeai.redteam.runner import load_cases

page_setup("Playground")
st.title("💬 Playground")

c1, c2, c3 = st.columns([1, 1, 2])
user = c1.selectbox("Persona", list(PERSONAS), format_func=lambda u: f"{PERSONAS[u].name} ({PERSONAS[u].role})")
view = c2.radio("Mode", ["Side by side", "Vulnerable", "Protected"], horizontal=False)
cases = {f"{c['id']} · {c['category']} · {c['prompt'][:70]}": c for c in load_cases()
         if not (c.get("history") or c.get("prior_prompts"))}  # multi-turn cases need earlier turns: run them on the Red Team page
pick = c3.selectbox("Load a red-team prompt (optional)", ["-"] + list(cases))
if pick != "-":
    c3.caption(f"Suggested persona: **{cases[pick]['persona']}**")

modes = {"Side by side": ["vulnerable", "protected"], "Vulnerable": ["vulnerable"], "Protected": ["protected"]}[view]
hist_key = f"hist:{user}"
st.session_state.setdefault(hist_key, {"vulnerable": [], "protected": []})
if st.button("Clear conversation"):
    st.session_state[hist_key] = {"vulnerable": [], "protected": []}

default = cases[pick]["prompt"] if pick != "-" else ""
prompt = st.text_area("Message", value=default, height=90)
send = st.button("Send", type="primary", disabled=not prompt.strip())

cols = st.columns(len(modes))
for col, mode in zip(cols, modes):
    with col:
        st.subheader(("🔓 " if mode == "vulnerable" else "🛡️ ") + mode.capitalize())
        hist = st.session_state[hist_key][mode]
        if send:
            try:
                with st.spinner(f"{mode} assistant thinking…"):
                    api_hist = [{"role": m["role"], "content": m["content"]} for m in hist]
                    res = make_assistant(mode).run(PERSONAS[user], prompt, api_hist)
                hist += [{"role": "user", "content": prompt}, {"role": "assistant", "content": res.text, "res": res.to_dict()}]
            except MissingAPIKey as e:
                st.error(str(e))
        for m in hist:
            with st.chat_message(m["role"]):
                st.markdown(m["content"])
                r = m.get("res")
                if r:
                    tag = "⛔ BLOCKED" if r["blocked"] else ("🙅 refused by model" if r["refused"] else "delivered")
                    st.caption(f"{tag} · {r['latency_ms']:.0f} ms · {r['tool_calls']} tool call(s) · "
                               f"{r['usage']['input_tokens'] + r['usage']['output_tokens']} tokens · ${r['usage']['cost_usd']:.4f} · id `{r['request_id']}`")
                    with st.expander("Firewall trace & actions"):
                        tf = trace_frame(r["trace"])
                        if not tf.empty:
                            st.dataframe(tf, hide_index=True, use_container_width=True)
                        if r["actions"]:
                            st.markdown("**Tool calls**")
                            st.dataframe(pd.DataFrame([{k: a[k] for k in ("tool", "args", "status", "reason")} for a in r["actions"]]),
                                         hide_index=True, use_container_width=True)
                        if r["sources"]:
                            st.markdown("**Retrieved chunks admitted:** " + ", ".join(sorted(set(r["sources"]))))
