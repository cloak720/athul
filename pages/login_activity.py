"""Login Activity: full event log plus the administrator simulation lab."""

from __future__ import annotations

import streamlit as st

from modules import login_monitor
from pages.components import date_range_input, format_activity, show_activity_table
from utils import sample_data, session
from utils.helpers import RISK_LEVELS, is_valid_ip, to_csv_bytes
from utils.styling import page_header, section_title, simulated_banner

FAILURE_TYPES = {
    "INVALID_PASSWORD": "Invalid password",
    "INVALID_USERNAME": "Invalid username",
    "ACCOUNT_DISABLED": "Account disabled",
}


def render() -> None:
    user = session.require_user()
    page_header("Login Activity", "Every authentication attempt recorded by Sentinel")

    if session.is_admin(user):
        log_tab, sim_tab = st.tabs(["Activity log", "Simulation lab (admin)"])
        with log_tab:
            _activity_log()
        with sim_tab:
            _simulation_lab(user)
    else:
        _activity_log()


def _activity_log() -> None:
    include_sim = session.include_simulated()
    c1, c2, c3, c4 = st.columns([1.4, 1, 1, 1])
    with c1:
        start, end = date_range_input("la_range", default_days=7)
    username = c2.text_input("Username contains", key="la_user", max_chars=100)
    ip = c3.text_input("IP address contains", key="la_ip", max_chars=45)
    status = c4.selectbox("Status", ["All", "SUCCESS", "FAILED"], key="la_status")
    c5, c6, c7 = st.columns([2, 1, 1])
    risks = c5.multiselect("Risk level", RISK_LEVELS, key="la_risk")
    limit = c6.selectbox("Rows", [100, 500, 1000, 5000], index=1, key="la_limit")
    show_agent = c7.checkbox("Show user agent", key="la_agent")

    filters = dict(
        start=start, end=end, username=username or None, ip_address=ip or None,
        status=None if status == "All" else status, include_simulated=include_sim,
        risk_levels=risks or None,
    )
    total = login_monitor.count_login_activity(**filters)
    df = login_monitor.get_login_activity(limit=limit, **filters)
    simulated_banner(int(df["is_simulated"].astype(int).sum()) if not df.empty else 0)

    st.caption(f"Showing {len(df):,} of {total:,} matching events (newest first).")
    show_activity_table(df, height=520, include_agent=show_agent)
    if not df.empty:
        st.download_button(
            "Export these rows (CSV)", to_csv_bytes(format_activity(df, include_agent=True)),
            file_name="sentinel_login_activity.csv", mime="text/csv", icon=":material/download:",
        )


def _simulation_lab(user: dict) -> None:
    st.markdown(
        '<div class="sim-banner">Everything created here is stored with the <b>SIMULATED</b> flag and is '
        "clearly labelled across the console. Detection runs automatically after each simulation. "
        "Attacker addresses default to the documentation-only ranges 192.0.2.x, 198.51.100.x and "
        "203.0.113.x.</div>",
        unsafe_allow_html=True,
    )
    known_users = sorted(set(login_monitor.get_known_usernames()) | set(sample_data.NORMAL_USERS))

    section_title("Random activity")
    c1, c2 = st.columns(2)
    with c1.form("sim_success"):
        st.markdown("**Successful logins**")
        count = st.number_input("Number of events", 1, 200, 10, key="ss_count")
        target = st.selectbox("Username", ["(random)"] + known_users, key="ss_user")
        source_ip = st.text_input("IP address (optional)", key="ss_ip", placeholder="random per user")
        if st.form_submit_button("Generate successful logins", type="primary"):
            if source_ip and not is_valid_ip(source_ip):
                st.error("Enter a valid IPv4 or IPv6 address.")
            else:
                result = sample_data.simulate_successful_logins(
                    int(count), user, None if target == "(random)" else target,
                    source_ip.strip() or None, session.client_ip(),
                )
                st.success(result.message())

    with c2.form("sim_failed"):
        st.markdown("**Failed logins**")
        count = st.number_input("Number of events", 1, 200, 10, key="sf_count")
        target = st.selectbox("Username", ["(random)"] + known_users, key="sf_user")
        source_ip = st.text_input("IP address (optional)", key="sf_ip", placeholder="random per user")
        failure = st.selectbox("Failure type", list(FAILURE_TYPES), format_func=FAILURE_TYPES.get, key="sf_type")
        if st.form_submit_button("Generate failed logins", type="primary"):
            if source_ip and not is_valid_ip(source_ip):
                st.error("Enter a valid IPv4 or IPv6 address.")
            else:
                result = sample_data.simulate_failed_logins(
                    int(count), user, None if target == "(random)" else target,
                    source_ip.strip() or None, failure, session.client_ip(),
                )
                st.success(result.message())

    section_title("Repeated failed attempts")
    with st.form("sim_repeat"):
        r1, r2, r3, r4 = st.columns(4)
        username = r1.text_input("Username", value="admin", max_chars=100)
        source_ip = r2.text_input("Source IP", value="203.0.113.50", max_chars=45)
        attempts = r3.number_input("Failed attempts", 1, 100, 6)
        interval = r4.number_input("Seconds between attempts", 1, 600, 10)
        r5, r6 = st.columns(2)
        failure = r5.selectbox("Failure type", list(FAILURE_TYPES), format_func=FAILURE_TYPES.get, key="rp_type")
        success_after = r6.checkbox("Finish with a successful login (compromised account)")
        if st.form_submit_button("Simulate repeated attempts", type="primary"):
            username = username.strip()
            if not username:
                st.error("Enter a username.")
            elif not is_valid_ip(source_ip):
                st.error("Enter a valid IPv4 or IPv6 address.")
            else:
                result = sample_data.simulate_repeated_failures(
                    username, source_ip.strip(), int(attempts), int(interval), user,
                    failure, success_after, session.client_ip(),
                )
                st.success(result.message())

    section_title("Attack scenarios")
    s1, s2 = st.columns([3, 1])
    scenario = s1.selectbox("Scenario", list(sample_data.SCENARIOS), format_func=sample_data.SCENARIOS.get)
    s1.caption(f"Designed to trigger detection rule {sample_data.SCENARIO_RULES[scenario]}.")
    s2.write("")
    s2.write("")
    if s2.button("Run scenario", type="primary", width="stretch"):
        result = sample_data.simulate_scenario(scenario, user, session.client_ip())
        st.success(result.message())
        if result.summary.alert_ids:
            st.info(f"Alert(s) raised or updated: {', '.join('#' + str(a) for a in result.summary.alert_ids)}. "
                    "Open Security Alerts to investigate.")
