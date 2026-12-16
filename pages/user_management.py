"""Administration: users, detection rules, demonstration data and audit log."""

from __future__ import annotations

import streamlit as st

from modules import alert_manager, audit, authentication
from pages.components import render_demo_controls
from utils import session
from utils.helpers import ROLES, SEVERITIES, to_csv_bytes
from utils.styling import page_header, section_title, style_table


def render() -> None:
    admin = session.require_admin()
    page_header("Administration", "Users, detection rules, demonstration data and audit trail")

    flash = st.session_state.pop("admin_flash", None)
    if flash:
        st.success(flash)

    users_tab, rules_tab, demo_tab, audit_tab = st.tabs(
        ["User management", "Detection rules", "Demonstration data", "Audit log"]
    )
    with users_tab:
        _users(admin)
    with rules_tab:
        _rules(admin)
    with demo_tab:
        render_demo_controls(admin, "admin")
    with audit_tab:
        _audit_log()


def _flash(message: str) -> None:
    st.session_state["admin_flash"] = message
    st.rerun()


def _users(admin: dict) -> None:
    users = authentication.list_users()
    table = users.copy()
    if not table.empty:
        table["is_active"] = table["is_active"].map(lambda v: "Active" if int(v) else "Disabled")
    st.dataframe(
        table.rename(columns={"user_id": "ID", "username": "Username", "email": "Email", "full_name": "Full Name",
                              "role": "Role", "is_active": "Status", "last_login_at": "Last Sign-in",
                              "password_changed_at": "Password Changed", "created_at": "Created"}),
        width="stretch", hide_index=True,
    )

    left, right = st.columns(2)
    with left:
        section_title("Add user")
        with st.form("create_user", clear_on_submit=True):
            username = st.text_input("Username", max_chars=50)
            full_name = st.text_input("Full name", max_chars=100)
            email = st.text_input("Email", max_chars=255)
            role = st.selectbox("Role", ROLES, index=1,
                                format_func=lambda r: "Administrator" if r == "ADMIN" else "Security Analyst")
            password = st.text_input("Initial password", type="password", max_chars=128)
            confirm = st.text_input("Confirm password", type="password", max_chars=128)
            if st.form_submit_button("Create user", type="primary", width="stretch"):
                if password != confirm:
                    st.error("The passwords do not match.")
                else:
                    ok, message = authentication.create_user(
                        username, email, full_name, role, password, admin, session.client_ip()
                    )
                    if ok:
                        _flash(message)
                    st.error(message)

    with right:
        section_title("Manage existing user")
        if users.empty:
            st.caption("No users yet.")
            return
        options = {int(r["user_id"]): f"{r['username']} ({r['role']}, {'active' if r['is_active'] else 'disabled'})"
                   for _, r in users.iterrows()}
        user_id = st.selectbox("User", list(options), format_func=options.get, key="mu_pick")
        target = users[users["user_id"] == user_id].iloc[0]

        c1, c2 = st.columns(2)
        with c1:
            new_role = st.selectbox("Role", ROLES, index=ROLES.index(target["role"]), key=f"mu_role_{user_id}")
            if st.button("Apply role", key=f"mu_apply_{user_id}", width="stretch"):
                ok, message = authentication.set_user_role(user_id, new_role, admin, session.client_ip())
                _flash(message) if ok else st.error(message)
        with c2:
            st.write("")
            st.write("")
            if int(target["is_active"]):
                if st.button("Disable account", key=f"mu_dis_{user_id}", width="stretch"):
                    ok, message = authentication.set_user_active(user_id, False, admin, session.client_ip())
                    _flash(message) if ok else st.error(message)
            else:
                if st.button("Enable account", key=f"mu_en_{user_id}", type="primary", width="stretch"):
                    ok, message = authentication.set_user_active(user_id, True, admin, session.client_ip())
                    _flash(message) if ok else st.error(message)

        with st.form(f"admin_pw_{user_id}", clear_on_submit=True):
            st.markdown("**Set a new password for this user**")
            pw = st.text_input("New password", type="password", max_chars=128)
            pw2 = st.text_input("Confirm", type="password", max_chars=128)
            if st.form_submit_button("Set password", width="stretch"):
                ok, message = authentication.admin_set_password(user_id, pw, pw2, admin, session.client_ip())
                _flash(message) if ok else st.error(message)


def _rules(admin: dict) -> None:
    st.caption(
        "Thresholds are read by the detection engine on every run. Changes apply to new analysis; use "
        "'Re-run detection' on the Security Alerts page to re-check stored activity."
    )
    rules = alert_manager.get_rules()
    display = rules.copy()
    display["is_enabled"] = display["is_enabled"].map(lambda v: "Enabled" if int(v) else "Disabled")
    st.dataframe(
        style_table(display.rename(columns={
            "rule_id": "Rule", "rule_name": "Name", "description": "Description", "severity": "Severity",
            "threshold": "Threshold", "window_seconds": "Window (s)", "secondary_threshold": "Min. distinct IPs",
            "is_enabled": "State", "updated_at": "Updated", "updated_by": "Updated By"})),
        width="stretch", hide_index=True,
    )
    if rules.empty:
        return
    section_title("Edit rule")
    rule_id = st.selectbox("Rule", rules["rule_id"].tolist(),
                           format_func=lambda r: f"{r} - {rules.set_index('rule_id').loc[r, 'rule_name']}")
    rule = rules[rules["rule_id"] == rule_id].iloc[0]
    with st.form(f"rule_{rule_id}"):
        c1, c2, c3, c4 = st.columns(4)
        threshold = c1.number_input("Threshold (events)", 1, 10000, int(rule["threshold"]))
        window = c2.number_input("Window (seconds)", 10, 86400, int(rule["window_seconds"]))
        severity = c3.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(rule["severity"]))
        enabled = c4.checkbox("Enabled", value=bool(int(rule["is_enabled"])))
        secondary = None
        if rule["secondary_threshold"] is not None and str(rule["secondary_threshold"]) not in ("nan", "None"):
            secondary = st.number_input("Minimum distinct IP addresses", 1, 1000, int(rule["secondary_threshold"]))
        if st.form_submit_button("Save rule", type="primary"):
            ok, message = alert_manager.update_rule(
                rule_id, int(threshold), int(window), severity, enabled,
                int(secondary) if secondary is not None else None, admin, session.client_ip(),
            )
            _flash(message) if ok else st.error(message)


def _audit_log() -> None:
    c1, c2, c3 = st.columns([1, 1, 1])
    actions = ["All"] + audit.get_audit_actions()
    action = c1.selectbox("Action", actions, key="au_action")
    username = c2.text_input("Username contains", key="au_user", max_chars=100)
    limit = c3.selectbox("Rows", [100, 500, 2000], index=1, key="au_limit")
    logs = audit.get_audit_logs(limit=limit, action=None if action == "All" else action, username=username or None)
    st.dataframe(
        logs.rename(columns={"audit_id": "ID", "created_at": "Time", "username": "User", "action": "Action",
                             "entity_type": "Entity", "entity_id": "Entity ID", "details": "Details",
                             "ip_address": "IP Address"}),
        width="stretch", hide_index=True, height=480,
    )
    if not logs.empty:
        st.download_button("Export audit log (CSV)", to_csv_bytes(logs), "sentinel_audit_log.csv", "text/csv",
                           icon=":material/download:")
