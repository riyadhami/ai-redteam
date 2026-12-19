"""Shared helpers for the Streamlit pages."""
from __future__ import annotations

import json

import altair as alt
import pandas as pd
import streamlit as st

from safeai import db
from safeai.config import get_settings

# Categorical slots 1 and 2 of the validated default palette (fixed order: vulnerable, protected).
MODE_COLORS = {"vulnerable": "#257de0", "protected": "#f47230"}
DECISION_ICON = {"pass": "✅ pass", "flag": "⚠️ flag", "redact": "✂️ redact", "block": "⛔ block", "info": "ℹ️ info"}


def page_setup(title: str) -> None:
    st.set_page_config(page_title=f"SafeAI · {title}", page_icon="🛡️", layout="wide")
    if not get_settings().api_key:
        st.warning("ANTHROPIC_API_KEY is not set. Copy `.env.example` to `.env` and add your key to run live requests. "
                   "Stored results and the audit log still work.", icon="🔑")


def trace_frame(trace: list[dict]) -> pd.DataFrame:
    if not trace:
        return pd.DataFrame()
    df = pd.DataFrame(trace)
    df["decision"] = df["decision"].map(lambda d: DECISION_ICON.get(d, d))
    return df[["stage", "check", "decision", "owasp", "detail", "latency_ms"]]


def mode_bar_chart(df: pd.DataFrame, x: str, y: str, title: str, y_title: str):
    """Horizontal grouped bars (every category label visible), one bar per mode, fixed colours,
    value labels so a 0% bar reads as zero rather than missing, tooltips, zero baseline."""
    order = ["vulnerable", "protected"]
    base = alt.Chart(df, title=title).encode(
        y=alt.Y(f"{x}:N", title=None, axis=alt.Axis(labelLimit=220, labelOverlap=False)),
        yOffset=alt.YOffset("mode:N", sort=order),
        x=alt.X(f"{y}:Q", title=y_title, scale=alt.Scale(domain=[0, 100])),
        tooltip=[x, "mode", alt.Tooltip(f"{y}:Q", format=".1f")],
    )
    bars = base.mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, size=10).encode(
        color=alt.Color("mode:N", sort=order, scale=alt.Scale(domain=list(MODE_COLORS), range=list(MODE_COLORS.values())),
                        legend=alt.Legend(orient="top", title=None)))
    labels = base.mark_text(align="left", dx=4, fontSize=11).encode(
        text=alt.Text(f"{y}:Q", format=".0f"), color=alt.value("#9c9c9c"))
    return (bars + labels).properties(height=alt.Step(13)).configure_axis(grid=True, gridOpacity=0.25)


def runs() -> list[dict]:
    return db.query("SELECT run_id, ts, config_json, summary_json FROM eval_runs ORDER BY ts DESC")


def load_summary(run_id: str) -> dict:
    r = db.query("SELECT summary_json FROM eval_runs WHERE run_id=?", (run_id,))
    return json.loads(r[0]["summary_json"]) if r else {}
