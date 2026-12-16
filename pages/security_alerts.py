"""Security Alerts: triage list, investigation view and status workflow."""

from __future__ import annotations

from html import escape

import streamlit as st

from modules import alert_manager, detection_engine
from pages.components import format_alerts, show_activity_table
from utils import session
from utils.helpers import ALERT_STATUSES, SEVERITIES, format_dt, humanize_status, to_csv_bytes
from utils.styling import alert_status_badge, metric_cards, page_header, section_title, severity_badge, style_table

LIST_COLUMNS = ["Alert ID", "Rule", "Title", "Severity", "Status", "Source IP", "Affected Username(s)",
                "Events", "Detected", "Updated By", "Source"]


def render() -> None:
    user = session.require_user()
    page_header("Security Alerts", "Detections raised by the rule engine")
    include_sim = session.include_simulated()

    flash = st.session_state.pop("alert_flash", None)
    if flash:
        st.success(flash)

    _, top_right = st.columns([3, 1])
    with top_right:
        if st.button("Re-run detection", icon=":material/policy:", width="stretch",
                     help="Re-analyse every stored login event against the current rules."):
            with st.spinner("Analysing stored login activity..."):
                summary = detection_engine.run_detection(full=True)
            from modules import audit
            audit.log_action("DETECTION_REANALYSIS", user, entity_type="detection",
                             details={"created": summary.alerts_created, "updated": summary.alerts_updated},
                             ip_address=session.client_ip())
            st.success(summary.message())

    all_alerts = alert_manager.get_alerts(include_simulated=include_sim, limit=5000)
    counts = all_alerts["status"].value_counts().to_dict() if not all_alerts.empty else {}
    active = all_alerts[all_alerts["status"].isin(["NEW", "INVESTIGATING"])] if not all_alerts.empty else all_alerts
    metric_cards([
        {"label": "New", "value": counts.get("NEW", 0), "sub": "awaiting triage", "accent": "#ef4444"},
        {"label": "Investigating", "value": counts.get("INVESTIGATING", 0), "sub": "in progress", "accent": "#f59e0b"},
        {"label": "Resolved", "value": counts.get("RESOLVED", 0), "sub": "closed", "accent": "#22c55e"},
        {"label": "False Positive", "value": counts.get("FALSE_POSITIVE", 0), "sub": "dismissed", "accent": "#8a9bb8"},
        {"label": "Active High/Critical",
         "value": int(active["severity"].isin(["HIGH", "CRITICAL"]).sum()) if not active.empty else 0,
         "sub": "needs attention", "accent": "#dc2626"},
    ])

    f1, f2, f3, f4 = st.columns(4)
    severities = f1.multiselect("Severity", SEVERITIES, key="al_sev")
    statuses = f2.multiselect("Status", ALERT_STATUSES, default=["NEW", "INVESTIGATING"],
                              format_func=humanize_status, key="al_status")
    ip_search = f3.text_input("Search IP address", key="al_ip", max_chars=45)
    user_search = f4.text_input("Search username", key="al_user", max_chars=100)

    alerts = alert_manager.get_alerts(
        severities=severities, statuses=statuses, ip_search=ip_search or None,
        username_search=user_search or None, include_simulated=include_sim,
    )

    if alerts.empty:
        st.info("No alerts match the current filters.")
    else:
        table = format_alerts(alerts)
        st.dataframe(
            style_table(table[LIST_COLUMNS]),
            width="stretch", hide_index=True, height=min(420, 40 + 35 * len(table)),
            column_config={"Detected": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm:ss")},
        )
        st.download_button("Export alerts (CSV)", to_csv_bytes(table), "sentinel_alerts.csv", "text/csv",
                           icon=":material/download:")

    section_title("Alert investigation")
    choices = alerts["alert_id"].tolist() if not alerts.empty else []
    preselect = st.session_state.get("selected_alert")
    if preselect and preselect not in choices:
        choices = [preselect] + choices
    if not choices:
        st.caption("Select filters that return alerts to open an investigation.")
        return
    labels = {}
    if not alerts.empty:
        labels = {int(r["alert_id"]): f"#{r['alert_id']} · {r['severity']} · {r['title']}" for _, r in alerts.iterrows()}
    alert_id = st.selectbox("Open alert", choices, format_func=lambda a: labels.get(int(a), f"#{a}"),
                            index=0, key="al_pick")
    st.session_state["selected_alert"] = int(alert_id)
    _alert_detail(int(alert_id), user)


def _alert_detail(alert_id: int, user: dict) -> None:
    alert = alert_manager.get_alert(alert_id)
    if not alert:
        st.warning("That alert no longer exists.")
        st.session_state.pop("selected_alert", None)
        return

    left, right = st.columns([3, 2])
    with left:
        source = "SIMULATED demonstration data" if alert["involves_simulated"] else "Live monitored activity"
        st.markdown(
            f"""<div class="panel">
            <div style="display:flex;gap:.5rem;align-items:center;margin-bottom:.6rem">
              {severity_badge(alert['severity'])} {alert_status_badge(alert['status'])}
              <span style="color:var(--muted);font-size:.8rem">Alert #{alert['alert_id']}</span>
            </div>
            <div style="font-size:1.1rem;font-weight:600;margin-bottom:.6rem">{escape(alert['title'])}</div>
            <div class="kv">
              <div class="k">Detection rule</div><div class="v">{escape(alert['rule_id'])} &middot; {escape(alert['rule_name'])}</div>
              <div class="k">Source IP</div><div class="v">{escape(alert['source_ip'] or 'multiple / n.a.')}</div>
              <div class="k">Affected username(s)</div><div class="v">{escape(alert['affected_usernames'] or '-')}</div>
              <div class="k">Related events</div><div class="v">{alert['event_count']}</div>
              <div class="k">Activity window</div><div class="v">{format_dt(alert['window_start'])} &rarr; {format_dt(alert['window_end'])}</div>
              <div class="k">Detected at</div><div class="v">{format_dt(alert['detected_at'])}</div>
              <div class="k">Last updated</div><div class="v">{format_dt(alert['updated_at'])} by {escape(alert['updated_by'] or 'system')}</div>
              <div class="k">Data source</div><div class="v">{source}</div>
            </div>
            <p style="margin-top:.9rem;color:var(--text);font-size:.9rem;line-height:1.5">{escape(alert['description'])}</p>
            </div>""",
            unsafe_allow_html=True,
        )

    with right:
        with st.form(f"status_form_{alert_id}", clear_on_submit=True):
            st.markdown("**Update status**")
            new_status = st.selectbox(
                "Status", ALERT_STATUSES, index=ALERT_STATUSES.index(alert["status"]),
                format_func=humanize_status,
            )
            note = st.text_area("Investigation note", max_chars=2000,
                                placeholder="Findings, actions taken, reason for closing...")
            if st.form_submit_button("Save", type="primary", width="stretch"):
                ok, message = alert_manager.update_alert_status(
                    alert_id, new_status, user, note, session.client_ip()
                )
                if ok:
                    st.session_state["alert_flash"] = message
                    st.rerun()
                st.error(message)
        with st.form(f"note_form_{alert_id}", clear_on_submit=True):
            note_only = st.text_area("Add a note without changing status", max_chars=2000)
            if st.form_submit_button("Add note", width="stretch"):
                ok, message = alert_manager.add_investigation_note(alert_id, user, note_only, session.client_ip())
                if ok:
                    st.session_state["alert_flash"] = message
                    st.rerun()
                st.error(message)

    tab_events, tab_history = st.tabs(["Related authentication events", "Investigation history"])
    with tab_events:
        events = alert_manager.get_alert_events(alert_id)
        show_activity_table(events, height=320, include_agent=True)
    with tab_history:
        history = alert_manager.get_investigations(alert_id)
        if history.empty:
            st.caption("No investigation activity yet.")
        else:
            history["previous_status"] = history["previous_status"].map(humanize_status)
            history["new_status"] = history["new_status"].map(humanize_status)
            history["analyst"] = history["analyst"].fillna("(deleted user)")
            st.dataframe(
                history.rename(columns={"created_at": "When", "analyst": "Analyst", "previous_status": "From",
                                        "new_status": "To", "note": "Note"}),
                width="stretch", hide_index=True,
            )
