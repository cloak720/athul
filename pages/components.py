"""UI pieces shared by several pages."""

from __future__ import annotations

from datetime import date, timedelta

import pandas as pd
import streamlit as st

from modules import login_monitor
from utils import sample_data, session
from utils.helpers import humanize_status
from utils.styling import style_table

ACTIVITY_DISPLAY = {
    "event_id": "Event ID",
    "event_time": "Timestamp",
    "username": "Username",
    "ip_address": "IP Address",
    "status": "Status",
    "event_type": "Event Type",
    "failure_reason": "Failure Reason",
    "risk_level": "Risk",
    "detection_status": "Detection",
    "is_simulated": "Source",
    "user_agent": "User Agent",
}


def format_activity(df: pd.DataFrame, include_agent: bool = False) -> pd.DataFrame:
    out = df.copy()
    if out.empty:
        return out.rename(columns=ACTIVITY_DISPLAY)
    out["is_simulated"] = out["is_simulated"].map(lambda v: "SIMULATED" if int(v) else "LIVE")
    out["event_type"] = out["event_type"].map(lambda v: login_monitor.EVENT_TYPE_LABELS.get(v, v))
    out["failure_reason"] = out["failure_reason"].fillna("-")
    if not include_agent:
        out = out.drop(columns=["user_agent"])
    return out.rename(columns=ACTIVITY_DISPLAY)


def show_activity_table(df: pd.DataFrame, height: int = 420, include_agent: bool = False) -> None:
    if df.empty:
        st.info("No authentication events match the current filters.")
        return
    table = format_activity(df, include_agent)
    st.dataframe(
        style_table(table),
        width="stretch",
        hide_index=True,
        height=height,
        column_config={
            "Timestamp": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm:ss"),
            "Event ID": st.column_config.NumberColumn(format="%d"),
        },
    )


def format_alerts(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    if out.empty:
        return out
    out["source_ip"] = out["source_ip"].fillna("multiple")
    out["involves_simulated"] = out["involves_simulated"].map(lambda v: "SIMULATED" if int(v) else "LIVE")
    out = out.rename(columns={
        "alert_id": "Alert ID", "rule_id": "Rule", "rule_name": "Rule Name", "title": "Title",
        "severity": "Severity", "status": "Status", "source_ip": "Source IP",
        "affected_usernames": "Affected Username(s)", "event_count": "Events",
        "detected_at": "Detected", "updated_by": "Updated By", "involves_simulated": "Source",
        "description": "Description",
    })
    return out


def date_range_input(key: str, default_days: int = 7, label: str = "Date range") -> tuple[date | None, date | None]:
    today = date.today()
    value = st.date_input(
        label,
        value=(today - timedelta(days=default_days - 1), today),
        max_value=today,
        key=key,
        format="YYYY-MM-DD",
    )
    if isinstance(value, (tuple, list)):
        if len(value) == 2:
            return value[0], value[1]
        if len(value) == 1:
            return value[0], value[0]
        return None, None
    return value, value


def status_label(value: str) -> str:
    return humanize_status(value)


def render_demo_controls(user: dict, key_prefix: str) -> None:
    """Admin-only controls to load or clear demonstration data."""
    if not session.is_admin(user):
        return
    simulated = login_monitor.simulated_event_count()
    st.markdown(
        "Loads one week of realistic sign-in activity plus one instance of every attack scenario "
        "(brute force, success after failures, password spraying, distributed failures, unusual "
        "frequency). All of it is stored and shown as **SIMULATED**."
    )
    st.caption(f"Simulated events currently stored: {simulated:,}")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Generate Demo Data", type="primary", icon=":material/science:",
                     key=f"{key_prefix}_gen", width="stretch"):
            with st.spinner("Generating activity and running detection..."):
                result = sample_data.load_demo_data(user, session.client_ip())
            st.success(result.message())
    with col2:
        confirm = st.checkbox("I understand this deletes all simulated events and their alerts",
                              key=f"{key_prefix}_confirm")
        if st.button("Clear Demo Data", icon=":material/delete_sweep:", key=f"{key_prefix}_clear",
                     disabled=not confirm or simulated == 0, width="stretch"):
            with st.spinner("Removing simulated data..."):
                events, alerts = sample_data.clear_simulated_data(user, session.client_ip())
            st.success(
                f"Removed {events:,} simulated event(s) and {alerts:,} related alert(s). "
                "User accounts and detection rules were not changed."
            )
