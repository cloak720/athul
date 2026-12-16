"""
SENTINEL - Login Activity & Intrusion Detection System

Entry point. Run with:  streamlit run app.py
"""

from __future__ import annotations

import logging
from html import escape

import streamlit as st

from config import APP_NAME, APP_TAGLINE, APP_VERSION, get_db_config

st.set_page_config(
    page_title=f"{APP_NAME} | {APP_TAGLINE}",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

from database.connection import DatabaseError  # noqa: E402
from pages import (  # noqa: E402
    auth,
    dashboard,
    ip_analysis,
    login_activity,
    profile,
    reports,
    security_alerts,
    user_management,
)
from utils import session  # noqa: E402
from utils.styling import inject_css  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
inject_css()


@st.cache_resource(show_spinner="Preparing database...")
def prepare_database() -> bool:
    """Create any missing tables and default rules once per server process."""
    from database.initialize_db import ensure_schema

    ensure_schema()
    return True


def render_database_error(message: str) -> None:
    cfg = get_db_config()
    st.markdown(
        '<div class="login-brand"><h1>SENTINEL</h1><p>Database connection required</p></div>',
        unsafe_allow_html=True,
    )
    _, col, _ = st.columns([1, 2.2, 1])
    with col:
        st.error(message)
        st.markdown(
            f"""
**Checklist**

1. Is MySQL running? In PowerShell: `Get-Service MySQL*` (status should be *Running*).
2. Does `.env` exist in the project folder? Copy it from `.env.example`.
3. Current settings: host `{escape(cfg.host)}`, port `{cfg.port}`, user `{escape(cfg.user or '(not set)')}`, database `{escape(cfg.name)}`.
4. Initialise the database: `python -m database.initialize_db`
5. See *Troubleshooting* in README.md for common errors.
"""
        )
        if st.button("Retry connection", type="primary", width="stretch"):
            from config import reload_config
            from database.connection import reset_pool

            reload_config()
            reset_pool()
            prepare_database.clear()
            st.rerun()


def render_sidebar(user: dict) -> None:
    with st.sidebar:
        role_label = "Administrator" if user["role"] == "ADMIN" else "Security Analyst"
        st.markdown(
            f'<div class="sb-user"><div class="who">{escape(user["full_name"])}</div>'
            f'<div class="meta">@{escape(user["username"])} &middot; {role_label}</div></div>',
            unsafe_allow_html=True,
        )
        st.toggle(
            "Include simulated data",
            value=True,
            key="include_simulated",
            help="Simulated demonstration events are always labelled. Turn this off to see live activity only.",
        )
        if st.button("Sign out", icon=":material/logout:", width="stretch"):
            from modules import audit

            audit.log_action("LOGOUT", user, entity_type="session", ip_address=session.client_ip())
            session.logout("You have been signed out.")
            st.rerun()
        st.caption(f"{APP_NAME} v{APP_VERSION}")


def build_pages(user: dict) -> dict[str, list]:
    pages = {
        "Monitoring": [
            st.Page(dashboard.render, title="Dashboard", icon=":material/monitoring:",
                    url_path="dashboard", default=True),
            st.Page(login_activity.render, title="Login Activity", icon=":material/fingerprint:",
                    url_path="login-activity"),
            st.Page(ip_analysis.render, title="IP Analysis", icon=":material/lan:", url_path="ip-analysis"),
        ],
        "Investigation": [
            st.Page(security_alerts.render, title="Security Alerts", icon=":material/notifications_active:",
                    url_path="alerts"),
            st.Page(reports.render, title="Reports", icon=":material/summarize:", url_path="reports"),
        ],
    }
    if session.is_admin(user):
        pages["Administration"] = [
            st.Page(user_management.render, title="Administration", icon=":material/admin_panel_settings:",
                    url_path="admin"),
        ]
    pages["Account"] = [
        st.Page(profile.render, title="My Profile", icon=":material/account_circle:", url_path="profile"),
    ]
    return pages


def main() -> None:
    try:
        prepare_database()
    except DatabaseError as exc:
        render_database_error(str(exc))
        return

    st.logo("assets/wordmark.svg", icon_image="assets/logo.svg", size="large")

    try:
        reset_token = st.query_params.get("reset_token")
        if reset_token:
            if st.session_state.get(session.SESSION_USER_KEY):
                session.logout()
            page = st.Page(auth.render_reset_from_link, title="Reset password", url_path="reset", default=True)
            st.navigation([page], position="hidden").run()
            return

        user = session.current_user()
        if not user:
            page = st.Page(auth.render, title="Sign in", url_path="login", default=True)
            st.navigation([page], position="hidden").run()
            return

        navigation = st.navigation(build_pages(user))
        render_sidebar(user)
        navigation.run()
    except DatabaseError as exc:
        st.error(f"Database problem: {exc}")
        if st.button("Retry"):
            st.rerun()


main()
