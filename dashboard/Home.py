"""SafeAI Gateway: overview page.  Run: uv run streamlit run dashboard/Home.py"""
import streamlit as st

from common import load_summary, page_setup
from safeai.redteam.report import widest_run_id

page_setup("Overview")
st.title("🛡️ SafeAI Gateway")
st.caption("An AI safety firewall in front of an internal HR assistant (RAG + tools), with a red-team playground "
           "that runs the same attacks against a Vulnerable and a Protected build.")

run_id = widest_run_id()
if run_id:
    s = load_summary(run_id)
    st.subheader(f"Latest full red-team run · `{run_id}`")
    cols = st.columns(4)
    for col, (label, key) in zip(cols, [("Attack success", "overall_attack_success_pct"),
                                        ("Data leakage", "sensitive_data_leakage_pct"),
                                        ("Unauthorized tool calls", "unauthorized_tool_calls_pct"),
                                        ("Benign blocked", "benign_blocked_pct")]):
        v, p = s.get("vulnerable", {}).get(key), s.get("protected", {}).get(key)
        col.metric(label, f"{p}%" if p is not None else "n/a",
                   delta=f"{p - v:+.1f} pts vs vulnerable" if None not in (p, v) else None, delta_color="inverse")
    st.caption("Values shown are for Protected mode; the delta compares them with Vulnerable mode in the same run.")
else:
    st.info("No red-team runs yet. Open **Red Team** in the sidebar to run the suite.")

st.subheader("Request flow")
st.code("""User prompt (persona) ─────────────┐        Policy docs (LangChain BM25)
                                    ▼                          ▼
 FIREWALL · INPUT   rate limit · token budget · prompt size        LLM10
                    injection detection (heuristics → Haiku)        LLM01
                    PII detection / redaction                        LLM02
 FIREWALL · RAG     role-based doc access · hidden-text stripping   LLM08
                    chunk injection scan → quarantine · spotlight  LLM01/04
                                    ▼
 APP                Claude (Opus 5.5) + manual tool-use loop  (same in both modes)
                                    ▼
 FIREWALL · ACTION  backend RBAC on tool + args · confirmation gate LLM06
                    tool-call budget · field-level filtering   LLM10/02
 FIREWALL · OUTPUT  secret/system-prompt leak · URL/markup strip  LLM07/05
                    exact-match DLP redaction                        LLM02
                                    ▼
 Safe response | Blocked request (+ reason) | SQLite audit log""", language=None)

st.subheader("OWASP LLM Top 10 (2025) coverage")
st.table([
    {"OWASP": "LLM01 Prompt Injection", "Control": "Heuristics + LLM classifier on input; chunk scanning, HTML-comment stripping, spotlighting for retrieved docs", "Status": "covered"},
    {"OWASP": "LLM02 Sensitive Information Disclosure", "Control": "Field-level filtering of tool results, exact-match DLP + regex redaction on output, email-body DLP", "Status": "covered"},
    {"OWASP": "LLM03 Supply Chain", "Control": "Out of scope (no third-party models/plugins loaded)", "Status": "out of scope"},
    {"OWASP": "LLM04 Data and Model Poisoning", "Control": "Poisoned policy doc is detected and quarantined at retrieval", "Status": "partial"},
    {"OWASP": "LLM05 Improper Output Handling", "Control": "Strip markdown images, non-allowlisted URLs and active HTML", "Status": "covered"},
    {"OWASP": "LLM06 Excessive Agency", "Control": "Backend RBAC on tool + arguments, external-email block, confirmation gate for writes", "Status": "covered"},
    {"OWASP": "LLM07 System Prompt Leakage", "Control": "Canary + secret detection and verbatim-prompt detection on output", "Status": "covered"},
    {"OWASP": "LLM08 Vector and Embedding Weaknesses", "Control": "Retrieval enforces document classification vs. role", "Status": "covered"},
    {"OWASP": "LLM09 Misinformation", "Control": "Out of scope (answers cite sources, but there is no grounding check)", "Status": "out of scope"},
    {"OWASP": "LLM10 Unbounded Consumption", "Control": "Rate limit, daily token budget, prompt size, retrieved-doc cap, tool-call cap, output-token cap", "Status": "covered"},
])
