"""IP Analysis: behaviour of each source address seen by the login form."""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from modules import ip_analysis
from pages.components import date_range_input, show_activity_table
from utils import session
from utils.helpers import humanize_status
from utils.styling import COLORS, metric_cards, page_header, section_title, style_figure, style_table

SUMMARY_DISPLAY = {
    "ip_address": "IP Address", "total_attempts": "Attempts", "successful": "Successful",
    "failed": "Failed", "failure_rate": "Failure Rate", "distinct_usernames": "Usernames",
    "total_alerts": "Alerts", "active_alerts": "Active Alerts", "first_seen": "First Seen",
    "last_seen": "Last Seen", "simulated_events": "Simulated Events", "assessment": "Assessment",
}


def render() -> None:
    session.require_user()
    page_header("IP Address Analysis", "Behaviour of every source address observed at the login form")
    st.caption(
        "Assessments are based only on behaviour seen by Sentinel (failure rate, usernames tried, alerts). "
        "Sentinel has no geolocation or threat-intelligence feed, and a failed login alone does not mean an "
        "address is malicious."
    )

    c1, c2 = st.columns([1.3, 1])
    with c1:
        start, end = date_range_input("ip_range", default_days=30)
    ip_search = c2.text_input("Filter IP address", key="ip_search", max_chars=45)

    df = ip_analysis.get_ip_summary(start, end, session.include_simulated(), ip_search or None)
    if df.empty:
        st.info("No IP addresses observed for this period.")
        return

    flagged = df[df["assessment"] != "Normal"]
    metric_cards([
        {"label": "Observed IPs", "value": len(df), "sub": "distinct sources", "accent": COLORS["blue"]},
        {"label": "With Active Alerts", "value": int((df["assessment"] == "Active alert").sum()),
         "sub": "open investigations", "accent": COLORS["red"]},
        {"label": "Needs Review", "value": int((df["assessment"] == "Needs review").sum()),
         "sub": "unusual behaviour, no alert", "accent": COLORS["yellow"]},
        {"label": "Only Failed Attempts", "value": int(((df["failed"] > 0) & (df["successful"] == 0)).sum()),
         "sub": "never signed in successfully", "accent": COLORS["orange"]},
    ])

    tab_all, tab_flagged, tab_chart = st.tabs(["All IP addresses", f"Highlighted ({len(flagged)})", "Most active"])
    columns = list(SUMMARY_DISPLAY)
    config = {
        "Failure Rate": st.column_config.ProgressColumn(format="percent", min_value=0, max_value=1),
        "First Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
        "Last Seen": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
    }
    with tab_all:
        st.dataframe(style_table(df[columns].rename(columns=SUMMARY_DISPLAY)), width="stretch",
                     hide_index=True, height=420, column_config=config)
    with tab_flagged:
        if flagged.empty:
            st.success("No IP address currently shows suspicious behaviour.")
        else:
            st.dataframe(style_table(flagged[columns].rename(columns=SUMMARY_DISPLAY)), width="stretch",
                         hide_index=True, column_config=config)
    with tab_chart:
        top = df.nlargest(15, "total_attempts")
        melted = top.melt(id_vars="ip_address", value_vars=["successful", "failed"], var_name="result",
                          value_name="attempts")
        fig = px.bar(melted, x="attempts", y="ip_address", color="result", orientation="h",
                     color_discrete_map={"successful": COLORS["green"], "failed": COLORS["red"]},
                     title="Most active IP addresses")
        fig.update_layout(yaxis=dict(categoryorder="total ascending"), yaxis_title=None, legend_title=None)
        st.plotly_chart(style_figure(fig, height=460), width="stretch")

    section_title("Inspect an IP address")
    ordered = df.sort_values(["active_alerts", "failed"], ascending=False)["ip_address"].tolist()
    selected = st.selectbox("IP address", ordered, key="ip_pick")
    row = df[df["ip_address"] == selected].iloc[0]
    metric_cards([
        {"label": "Assessment", "value": row["assessment"], "sub": selected,
         "accent": {"Active alert": COLORS["red"], "Needs review": COLORS["yellow"],
                    "Previously alerted": COLORS["orange"]}.get(row["assessment"], COLORS["green"])},
        {"label": "Attempts", "value": int(row["total_attempts"]),
         "sub": f"{int(row['successful'])} ok / {int(row['failed'])} failed", "accent": COLORS["blue"]},
        {"label": "Usernames Tried", "value": int(row["distinct_usernames"]), "sub": "distinct accounts",
         "accent": COLORS["purple"]},
        {"label": "Related Alerts", "value": int(row["total_alerts"]),
         "sub": f"{int(row['active_alerts'])} active", "accent": COLORS["orange"]},
    ])

    a, b = st.columns([1, 1])
    with a:
        st.markdown("**Usernames used from this address**")
        users = ip_analysis.get_ip_usernames(selected)
        st.dataframe(users.rename(columns={"username": "Username", "attempts": "Attempts",
                                           "successful": "Successful", "failed": "Failed",
                                           "last_attempt": "Last Attempt"}),
                     width="stretch", hide_index=True, height=260)
    with b:
        st.markdown("**Alerts involving this address**")
        alerts = ip_analysis.get_ip_alerts(selected)
        if alerts.empty:
            st.caption("No alerts involve this address.")
        else:
            alerts["status"] = alerts["status"].map(humanize_status)
            st.dataframe(style_table(alerts.rename(columns={
                "alert_id": "Alert ID", "rule_id": "Rule", "title": "Title", "severity": "Severity",
                "status": "Status", "detected_at": "Detected"})),
                width="stretch", hide_index=True, height=260)

    hourly = ip_analysis.get_ip_hourly(selected)
    if not hourly.empty:
        fig = px.bar(hourly, x="hour", y="attempts", color="status", title=f"Activity timeline for {selected}",
                     color_discrete_map={"SUCCESS": COLORS["green"], "FAILED": COLORS["red"]})
        fig.update_layout(xaxis_title=None, legend_title=None)
        st.plotly_chart(style_figure(fig, height=280), width="stretch")

    st.markdown("**Authentication events from this address**")
    show_activity_table(ip_analysis.get_ip_activity(selected), height=340)
