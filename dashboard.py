"""Local SOC analyst console. Demo data is synthetic."""
import os
from pathlib import Path

import streamlit as st

from soclab.ai import explain
from soclab.core import correlate_auth, read_jsonl, report, summarize
from soclab.indexer import fetch_alerts, fetch_system_events
from soclab.store import load_findings

st.set_page_config(page_title="SOC Analyst Console", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.block-container {padding-top: 4.5rem; max-width: 1450px;}
[data-testid='stToolbar'] {visibility: hidden;}
[data-testid="stMetric"] {border: 1px solid #334155; border-radius: 12px; padding: 16px 18px;}
[data-testid="stSidebar"] {border-right: 1px solid #334155;}
</style>
""", unsafe_allow_html=True)

st.sidebar.markdown("## 🛡️ SOC workspace")
source = st.sidebar.selectbox("Data source", [
    "Synthetic fixture", "Sanitized real FIM evidence", "Local JSONL", "Local finding store",
    "Wazuh indexer", "System activity events", "Authentication events"],
    index=1 if os.getenv("SOCLAB_EVIDENCE_DEMO") == "1" else 0)
st.sidebar.caption("Local analyst console · Read-only analysis")

try:
    if source == "Wazuh indexer":
        alerts = fetch_alerts(st.sidebar.number_input("Maximum findings", 1, 1000, 200))
    elif source in ("System activity events", "Authentication events"):
        alerts = fetch_system_events(st.sidebar.number_input("Maximum events", 1, 1000, 200),
                                     auth_only=source == "Authentication events")
    elif source == "Sanitized real FIM evidence":
        alerts = list(read_jsonl(Path(__file__).parent / "fixtures/verified-fim-sanitized.jsonl"))
    elif source == "Local finding store":
        path = st.sidebar.text_input("SQLite finding store path")
        if not path:
            st.stop()
        alerts = load_findings(path)
    elif source == "Local JSONL":
        path = st.sidebar.text_input("JSONL file path")
        if not path:
            st.stop()
        alerts = list(read_jsonl(Path(path)))
    else:
        fixture = "portfolio-demo.jsonl" if os.getenv("SOCLAB_PORTFOLIO_DEMO") == "1" else "alerts.jsonl"
        alerts = list(read_jsonl(Path(__file__).parent / "fixtures" / fixture))
except Exception as exc:
    st.error("Unable to load records. Check configuration and file access.")
    st.text(type(exc).__name__)
    st.stop()

stats = summarize(alerts)
matches = correlate_auth(alerts)
st.caption("SECURITY OPERATIONS  /  ANALYST CONSOLE")
st.title("SOC analyst console")
st.caption("Review security findings, correlate authentication activity and prepare investigation reports.")
if source == "Synthetic fixture":
    st.info("Demo mode · All records shown are synthetic.", icon="ℹ️")
elif source == "Sanitized real FIM evidence":
    st.info("Sanitized real evidence · One verified Wazuh finding, with identifiers redacted and time rounded.", icon="ℹ️")

view = st.radio("Workspace view", ["Overview", "Investigation"], horizontal=True, label_visibility="collapsed")
if view == "Overview":
    a, b, c, d = st.columns(4)
    a.metric("Records", stats["total"])
    b.metric("High priority", stats["high_priority"])
    c.metric("Endpoints", len(stats["by_agent"]))
    d.metric("Auth correlations", len(matches))
    left, right = st.columns([1.5, 1])
    with left:
        st.subheader("Severity distribution")
        if stats["by_level"]:
            st.bar_chart({f'{k:02d}': v for k, v in stats["by_level"].items()}, height=210,
                         color="#2dd4bf", x_label="Normalized level", y_label="Records")
        else:
            st.caption("No records in this source.")
    with right:
        st.subheader("Authentication correlations")
        if matches:
            st.warning(f"{len(matches)} sequence(s) need analyst review.", icon="⚠️")
            st.caption("Five failures followed by success for the same account, source and endpoint within ten minutes.")
            st.dataframe(matches, width="stretch")
        else:
            st.caption("No matching sequence in the loaded records.")
    st.subheader("Recent records")
    minimum = st.slider("Minimum normalized level", 0, 15, 0)
    selected = [a for a in alerts if a["level"] >= minimum]
    st.dataframe(selected, width="stretch", hide_index=True)
else:
    st.subheader("Investigation workspace")
    st.caption("Review the evidence and export a draft report for analyst validation.")
    scope = st.selectbox("Investigation scope", ["Authentication sequence", "All loaded records"] if matches else ["All loaded records"])
    if scope == "Authentication sequence":
        ids = {item for match in matches for item in [*match["failure_ids"], match["success_id"]]}
        selected = [a for a in alerts if a["id"] in ids]
    else:
        selected = alerts
    st.markdown(report(selected))
    st.download_button("Download investigation report", report(selected), "investigation.md", "text/markdown")

if selected and st.checkbox("Enable local AI explanation"):
    model = st.text_input("Installed Ollama model", value=os.environ.get("OLLAMA_MODEL", ""))
    index = st.selectbox("Record", range(len(selected)),
                         format_func=lambda i: f"{selected[i]['id']} · {selected[i]['description'][:80]}")
    if st.button("Explain finding", disabled=not model):
        try:
            st.text(explain(selected[index], model))
        except Exception as exc:
            st.error("Local explanation failed. Check the model and Ollama service.")
            st.text(type(exc).__name__)
