"""Main security operations dashboard."""

from __future__ import annotations

from datetime import date, timedelta

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules import login_monitor, reports
from pages.components import date_range_input, render_demo_controls, show_activity_table
from utils import session
from utils.styling import (
    COLORS,
    SEVERITY_COLORS,
    metric_cards,
    page_header,
    section_title,
    simulated_banner,
    style_figure,
)

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def render() -> None:
    user = session.require_user()
    include_sim = session.include_simulated()
    page_header("Security Dashboard", "Authentication activity and detection overview")

    top_left, top_right = st.columns([3, 1])
    with top_left:
        start, end = date_range_input("dash_range", default_days=7, label="Reporting period")
    with top_right:
        st.write("")
        st.write("")
        if st.button("Refresh data", icon=":material/refresh:", width="stretch"):
            st.rerun()

    stats = reports.get_summary_stats(start, end, include_sim)
    simulated_banner(stats["simulated"] if include_sim else 0)

    metric_cards([
        {"label": "Total Login Attempts", "value": f"{stats['total']:,}",
         "sub": f"{stats['unique_usernames']:,} usernames seen", "accent": COLORS["blue"]},
        {"label": "Successful Logins", "value": f"{stats['successful']:,}",
         "sub": f"{100 - stats['failure_rate']:.1f}% of attempts" if stats["total"] else "-",
         "accent": COLORS["green"]},
        {"label": "Failed Logins", "value": f"{stats['failed']:,}",
         "sub": f"{stats['failure_rate']:.1f}% failure rate", "accent": COLORS["red"]},
        {"label": "Active Security Alerts", "value": f"{stats['active_alerts']:,}",
         "sub": f"{stats['active_high_alerts']:,} high or critical", "accent": COLORS["orange"]},
        {"label": "Unique IP Addresses", "value": f"{stats['unique_ips']:,}",
         "sub": "distinct sources", "accent": COLORS["purple"]},
        {"label": "Suspicious Attempts", "value": f"{stats['suspicious']:,}",
         "sub": "events linked to alerts", "accent": COLORS["yellow"]},
    ])

    if stats["total"] == 0:
        st.info(
            "No authentication activity in this period yet. Sign-in attempts on this console are "
            "recorded automatically" + (", or load demonstration data below." if session.is_admin(user) else ".")
        )
    else:
        _charts(start, end, include_sim, stats)

    section_title("Recent Authentication Activity")
    f1, f2, f3 = st.columns(3)
    username = f1.text_input("Username contains", key="dash_user", max_chars=100)
    ip = f2.text_input("IP address contains", key="dash_ip", max_chars=45)
    status = f3.selectbox("Login status", ["All", "SUCCESS", "FAILED"], key="dash_status")
    recent = login_monitor.get_login_activity(
        limit=50, start=start, end=end, username=username or None, ip_address=ip or None,
        status=None if status == "All" else status, include_simulated=include_sim,
    )
    show_activity_table(recent, height=380)

    if session.is_admin(user):
        with st.expander("Demonstration data (administrator)", icon=":material/science:"):
            render_demo_controls(user, "dash")


def _charts(start, end, include_sim, stats) -> None:
    c1, c2 = st.columns([1, 2])
    with c1:
        fig = go.Figure(go.Pie(
            labels=["Successful", "Failed"],
            values=[stats["successful"], stats["failed"]],
            hole=0.62,
            marker=dict(colors=[COLORS["green"], COLORS["red"]], line=dict(color=COLORS["bg"], width=2)),
            textinfo="percent",
        ))
        fig.update_layout(title="Successful vs Failed Logins",
                          legend=dict(orientation="h", yanchor="top", y=-0.02, xanchor="center", x=0.5),
                          annotations=[dict(
            text=f"<b>{stats['total']:,}</b><br>attempts", showarrow=False, font=dict(size=14))])
        fig = style_figure(fig)
        fig.update_layout(legend=dict(orientation="h", yanchor="top", y=-0.02, xanchor="center", x=0.5))
        st.plotly_chart(fig, width="stretch")
    with c2:
        hourly = reports.get_hourly_activity(start, end, include_sim)
        if not hourly.empty:
            fig = px.area(hourly, x="period", y="attempts", color="status",
                          color_discrete_map={"SUCCESS": COLORS["green"], "FAILED": COLORS["red"]},
                          title="Login Activity Over Time (hourly)")
            fig.update_traces(line=dict(width=1.5))
            fig.update_layout(xaxis_title=None, yaxis_title="Attempts", legend_title=None)
            st.plotly_chart(style_figure(fig), width="stretch")

    c3, c4 = st.columns(2)
    with c3:
        by_ip = reports.get_failed_by_ip(start, end, include_sim, limit=10)
        if not by_ip.empty:
            fig = px.bar(by_ip.sort_values("failed_attempts"), x="failed_attempts", y="ip_address",
                         orientation="h", title="Failed Login Attempts by IP Address",
                         color_discrete_sequence=[COLORS["red"]], hover_data=["usernames_tried"])
            fig.update_layout(xaxis_title="Failed attempts", yaxis_title=None)
            st.plotly_chart(style_figure(fig), width="stretch")
        else:
            st.info("No failed logins in this period.")
    with c4:
        by_user = reports.get_failed_by_user(start, end, include_sim, limit=10)
        if not by_user.empty:
            fig = px.bar(by_user.sort_values("failed_attempts"), x="failed_attempts", y="username",
                         orientation="h", title="Top Accounts with Failed Logins",
                         color_discrete_sequence=[COLORS["orange"]], hover_data=["source_ips"])
            fig.update_layout(xaxis_title="Failed attempts", yaxis_title=None)
            st.plotly_chart(style_figure(fig), width="stretch")

    c5, c6 = st.columns(2)
    with c5:
        sev = reports.get_alerts_by_severity(start, end, include_sim)
        if not sev.empty:
            grouped = sev.groupby("severity", as_index=False)["alerts"].sum()
            grouped["order"] = grouped["severity"].map(SEVERITY_ORDER.index)
            grouped = grouped.sort_values("order")
            fig = px.bar(grouped, x="severity", y="alerts", color="severity",
                         color_discrete_map=SEVERITY_COLORS, title="Security Alerts by Severity")
            fig.update_layout(showlegend=False, xaxis_title=None, yaxis_title="Alerts")
            st.plotly_chart(style_figure(fig), width="stretch")
        else:
            st.info("No security alerts were raised in this period.")
    with c6:
        daily = reports.get_daily_stats(start, end, include_sim)
        if not daily.empty:
            fig = go.Figure()
            fig.add_bar(x=daily["day"], y=daily["successful"], name="Successful", marker_color=COLORS["green"])
            fig.add_bar(x=daily["day"], y=daily["failed"], name="Failed", marker_color=COLORS["red"])
            fig.add_scatter(x=daily["day"], y=daily["suspicious"], name="Suspicious", mode="lines+markers",
                            line=dict(color=COLORS["yellow"], width=2))
            fig.update_layout(barmode="stack", title="Daily Login Activity", yaxis_title="Events")
            st.plotly_chart(style_figure(fig), width="stretch")
