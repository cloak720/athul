"""Reports & Analytics with CSV exports."""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from modules import login_monitor, reports
from utils import session
from utils.helpers import humanize_status, to_csv_bytes
from utils.styling import COLORS, SEVERITY_COLORS, metric_cards, page_header, section_title, style_figure, style_table
from pages.components import date_range_input


def render() -> None:
    session.require_user()
    page_header("Reports & Analytics", "Summaries and exports built from stored records")
    include_sim = session.include_simulated()

    c1, c2 = st.columns([1.3, 2])
    with c1:
        start, end = date_range_input("rep_range", default_days=30, label="Report period")
    with c2:
        st.caption(
            f"Period: {start or 'beginning'} to {end or 'today'} · "
            f"{'including' if include_sim else 'excluding'} simulated demonstration data"
        )

    stats = reports.get_summary_stats(start, end, include_sim)

    section_title("Login activity summary")
    metric_cards([
        {"label": "Attempts", "value": f"{stats['total']:,}", "sub": f"{stats['unique_usernames']} usernames",
         "accent": COLORS["blue"]},
        {"label": "Successful", "value": f"{stats['successful']:,}", "sub": "", "accent": COLORS["green"]},
        {"label": "Failed", "value": f"{stats['failed']:,}", "sub": f"{stats['failure_rate']}% failure rate",
         "accent": COLORS["red"]},
        {"label": "Suspicious", "value": f"{stats['suspicious']:,}", "sub": "linked to alerts",
         "accent": COLORS["yellow"]},
        {"label": "Alerts Raised", "value": f"{stats['total_alerts']:,}",
         "sub": f"{stats['active_alerts']} still active", "accent": COLORS["orange"]},
    ])
    daily = reports.get_daily_stats(start, end, include_sim)
    if not daily.empty:
        st.dataframe(daily.rename(columns={"day": "Date", "total": "Attempts", "successful": "Successful",
                                           "failed": "Failed", "suspicious": "Suspicious",
                                           "unique_ips": "Unique IPs"}),
                     width="stretch", hide_index=True, height=240)

    section_title("Failed login analysis")
    a, b = st.columns(2)
    with a:
        reasons = reports.get_failure_reasons(start, end, include_sim)
        if reasons.empty:
            st.caption("No failed logins in this period.")
        else:
            reasons["event_type"] = reasons["event_type"].map(lambda v: login_monitor.EVENT_TYPE_LABELS.get(v, v))
            fig = px.pie(reasons, names="event_type", values="attempts", hole=0.55, title="Failure reasons",
                         color_discrete_sequence=[COLORS["red"], COLORS["orange"], COLORS["yellow"]])
            st.plotly_chart(style_figure(fig, height=300), width="stretch")
    with b:
        targeted = reports.get_failed_by_user(start, end, include_sim, limit=10)
        st.markdown("**Most targeted user accounts**")
        st.dataframe(targeted.rename(columns={"username": "Username", "failed_attempts": "Failed Attempts",
                                              "source_ips": "Source IPs", "last_failure": "Last Failure"}),
                     width="stretch", hide_index=True, height=300)

    section_title("Most active IP addresses")
    active_ips = reports.get_most_active_ips(start, end, include_sim, limit=10)
    st.dataframe(active_ips.rename(columns={"ip_address": "IP Address", "attempts": "Attempts",
                                            "successful": "Successful", "failed": "Failed",
                                            "usernames": "Usernames"}),
                 width="stretch", hide_index=True)

    section_title("Brute-force detection summary")
    bf = reports.get_brute_force_alerts(start, end, include_sim)
    if bf.empty:
        st.caption("No brute-force alerts (rule BF-001) in this period.")
    else:
        bf["status"] = bf["status"].map(humanize_status)
        st.dataframe(bf.rename(columns={"alert_id": "Alert ID", "source_ip": "Source IP",
                                        "affected_usernames": "Targeted Accounts", "event_count": "Failed Attempts",
                                        "window_start": "First Attempt", "window_end": "Last Attempt",
                                        "status": "Status", "detected_at": "Detected"}),
                     width="stretch", hide_index=True)

    section_title("Security alert summary")
    x, y = st.columns(2)
    with x:
        by_rule = reports.get_alerts_by_rule(start, end, include_sim)
        st.dataframe(by_rule.rename(columns={"rule_id": "Rule", "rule_name": "Rule Name", "alerts": "Alerts",
                                             "active": "Active", "events_involved": "Events Involved"}),
                     width="stretch", hide_index=True)
    with y:
        sev = reports.get_alerts_by_severity(start, end, include_sim)
        if not sev.empty:
            sev["status"] = sev["status"].map(humanize_status)
            fig = px.bar(sev, x="severity", y="alerts", color="status", title="Alerts by severity and status",
                         category_orders={"severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                         color_discrete_map={"New": "#ef4444", "Investigating": "#f59e0b",
                                             "Resolved": "#22c55e", "False Positive": "#8a9bb8"})
            fig.update_layout(xaxis_title=None, legend_title=None)
            st.plotly_chart(style_figure(fig, height=300), width="stretch")
        else:
            st.caption("No alerts in this period.")

    section_title("Export (CSV)")
    e1, e2, e3 = st.columns(3)
    stamp = f"{start or 'all'}_{end or 'all'}"
    with e1:
        logs = reports.export_login_logs(start, end, include_sim)
        st.download_button(f"Authentication logs ({len(logs):,} rows)", to_csv_bytes(logs),
                           f"sentinel_auth_logs_{stamp}.csv", "text/csv", icon=":material/download:",
                           width="stretch", disabled=logs.empty)
    with e2:
        alerts = reports.export_alerts(start, end, include_sim)
        st.download_button(f"Security alerts ({len(alerts):,} rows)", to_csv_bytes(alerts),
                           f"sentinel_alerts_{stamp}.csv", "text/csv", icon=":material/download:",
                           width="stretch", disabled=alerts.empty)
    with e3:
        st.download_button(f"Login statistics ({len(daily):,} days)", to_csv_bytes(daily),
                           f"sentinel_login_statistics_{stamp}.csv", "text/csv", icon=":material/download:",
                           width="stretch", disabled=daily.empty)
