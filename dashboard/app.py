"""SOC dashboard. Run: streamlit run dashboard/app.py

Log and model text is untrusted, so it is shown with st.text, st.code or
st.dataframe and never rendered as Markdown or HTML.
"""
import json

import altair as alt
import pandas as pd
import streamlit as st

from soc_analyst import api_client
from soc_analyst.config import get_settings

LEVELS = ["critical", "high", "medium", "low"]
COLORS = ["#F0556A", "#F59E42", "#E8CF5A", "#6FA8DC"]


def call(method: str, path: str, **kwargs):
    try:
        return api_client.request_json(method, get_settings().api_url, path, **kwargs)
    except api_client.ApiError as exc:
        st.error(str(exc))
        st.stop()


def load_events(analysis_id: str) -> pd.DataFrame:
    rows: list[dict] = []
    while True:
        page = call("GET", f"/api/analyses/{analysis_id}/events",
                    params={"offset": len(rows), "limit": 1000})
        rows += page
        if len(page) < 1000:
            return pd.DataFrame(rows)


def timeline(events: pd.DataFrame, alerts: list[dict]) -> None:
    worst: dict[str, str] = {}
    for a in sorted(alerts, key=lambda a: LEVELS.index(a["severity"])):
        worst.setdefault(a["event_ref"], a["severity"])
    data = events.assign(
        time=pd.to_datetime(events["timestamp"], utc=True, format="ISO8601"),
        level=events["event_ref"].map(worst).fillna("no alert"),
    ).dropna(subset=["time"])
    chart = alt.Chart(data[["time", "category", "level", "process_name"]]).mark_circle(
        size=160).encode(
        x=alt.X("time:T", title="Time (UTC)", scale=alt.Scale(type="utc")),
        y=alt.Y("category:N", title=None),
        color=alt.Color("level:N", scale=alt.Scale(
            domain=LEVELS + ["no alert"], range=COLORS + ["#7D8B99"])),
        tooltip=["time:T", "process_name:N", "level:N"])
    st.altair_chart(chart, width="stretch")


def overview(analysis: dict, events: pd.DataFrame, alerts: list[dict]) -> None:
    cols = st.columns(3)
    cols[0].metric("Events processed", analysis["event_count"])
    cols[1].metric("Security alerts", analysis["alert_count"])
    cols[2].metric("Incidents", analysis["incident_count"])
    st.subheader("Alerts by severity")
    for col, level in zip(st.columns(4), LEVELS):
        col.metric(level.title(), analysis["severity_counts"][level])
    if events.empty:
        st.info("This file contained no usable events.")
        return
    st.subheader("Timeline")
    timeline(events, alerts)
    st.subheader("Suspicious activity")
    if alerts:
        st.dataframe(pd.DataFrame(alerts)[
            ["severity", "confidence", "rule_name", "event_ref"]],
            hide_index=True, width="stretch")
    else:
        st.info("No rules matched. This does not prove the host is safe.")
    st.subheader("Recent events")
    st.dataframe(events[["timestamp", "category", "process_name", "parent_name", "user"]]
                 .tail(50).iloc[::-1], hide_index=True, width="stretch")


def show_explanation(result: dict) -> None:
    if result["status"] != "ok":
        st.warning("AI explanation unavailable. Detection results are unaffected.")
        st.text(result["error"])
        return
    a = result["analysis"]
    st.caption("AI-generated. Verify against the evidence before acting.")
    st.text(f"Assessment: {a['assessment']}")
    st.text(a["summary"])
    st.text(a["why_alerted"])
    sections = [
        ("Observations", [f"{o['statement']} ({o['event_ref']})" for o in a["observations"]]),
        ("Hypotheses", a["hypotheses"]),
        ("Investigation steps", a["investigation_steps"]),
        ("Remediation recommendations", a["remediation_recommendations"]),
    ]
    for title, lines in sections:
        st.markdown(f"**{title}**")
        for line in lines:
            st.text(f"- {line}")
    if result["sources"]:
        st.markdown("**Reference documents retrieved**")
        st.dataframe(pd.DataFrame(result["sources"]), hide_index=True, width="stretch")


def investigation(analysis: dict, events: pd.DataFrame) -> None:
    incidents = {i["incident_id"]: i for i in analysis["incidents"]}
    if not incidents:
        st.info("There are no incidents to investigate.")
        return
    chosen = st.selectbox("Incident", list(incidents), format_func=lambda key:
                          f"{key}: {incidents[key]['severity']}, score {incidents[key]['score']}")
    incident = incidents[chosen]
    st.text(f"Confidence: {incident['confidence']}")
    st.text("\n".join(incident["breakdown"]))

    for alert in incident["detections"]:
        with st.expander(f"{alert['rule_id']} {alert['rule_name']} ({alert['severity']})"):
            st.text(alert["explanation"])
            st.text(f"MITRE ATT&CK: {', '.join(alert['mitre']) or 'not mapped'}")
            st.text(f"Possible harmless cause: {alert['benign_causes']}")
            st.code(json.dumps(alert["evidence"], indent=2), language="json")
            match = events[events["event_ref"] == alert["event_ref"]]
            if not match.empty:
                st.caption("Original event")
                st.code(json.dumps(match.iloc[0]["raw"], indent=2), language="json")

    saved = st.session_state.setdefault("explanations", {})
    key = (analysis["analysis_id"], chosen)
    if st.button("Explain with AI", type="primary"):
        with st.spinner("The local model is working. This can take a few minutes."):
            saved[key] = call(
                "POST", f"/api/analyses/{key[0]}/incidents/{chosen}/explain",
                timeout=get_settings().llm_timeout_seconds * 2 + 60)
    if key not in saved:
        stored = call("GET", f"/api/analyses/{key[0]}/incidents/{chosen}/explanation")
        if stored:
            saved[key] = stored
    if key in saved:
        show_explanation(saved[key])
    try:
        pdf = api_client.request_bytes(
            get_settings().api_url,
            f"/api/analyses/{key[0]}/incidents/{chosen}/report.pdf")
    except api_client.ApiError as exc:
        st.error(str(exc))
    else:
        st.download_button("Download PDF report", pdf, f"{chosen}.pdf", "application/pdf")


st.set_page_config(page_title="SOC Analyst", layout="wide")
st.title("AI-powered SOC analyst")
with st.sidebar:
    page = st.radio("View", ["Overview", "Investigation"])
    upload = st.file_uploader("Log export", type=["json", "csv"])
    if upload and st.button("Analyze file"):
        created = call("POST", "/api/analyses",
                       files={"file": (upload.name, upload.getvalue())})
        st.session_state["analysis_id"] = created["analysis_id"]
    history = {a["analysis_id"]: a for a in call("GET", "/api/analyses")}
    if history:
        if st.session_state.get("analysis_id") not in history:
            st.session_state["analysis_id"] = next(iter(history))
        st.selectbox("Analysis", list(history), key="analysis_id", format_func=lambda k:
                     f"{history[k]['filename']} ({history[k]['created_at'][11:19]} UTC)")

if not history:
    st.info("Upload a JSON or CSV log export in the sidebar, then choose Analyze file.")
    st.stop()

current = call("GET", f"/api/analyses/{st.session_state['analysis_id']}")
all_events = load_events(current["analysis_id"])
if current["errors"]:
    st.warning(f"{len(current['errors'])} record(s) could not be read.")
if page == "Overview":
    overview(current, all_events,
             [a for i in current["incidents"] for a in i["detections"]])
else:
    investigation(current, all_events)
