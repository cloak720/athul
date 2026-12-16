"""My Profile: account details and password change."""

from __future__ import annotations

from html import escape

import streamlit as st

from modules import authentication
from utils import session
from utils.helpers import format_dt
from utils.styling import page_header, section_title


def render() -> None:
    user = session.require_user()
    page_header("My Profile", "Account details and password")
    record = authentication.get_user_by_id(user["user_id"]) or {}

    left, right = st.columns([1, 1])
    with left:
        section_title("Account")
        st.markdown(
            f"""<div class="panel"><div class="kv">
            <div class="k">Full name</div><div class="v">{escape(record.get('full_name', ''))}</div>
            <div class="k">Username</div><div class="v">{escape(record.get('username', ''))}</div>
            <div class="k">Email</div><div class="v">{escape(record.get('email', ''))}</div>
            <div class="k">Role</div><div class="v">{escape(record.get('role', ''))}</div>
            <div class="k">Last sign-in</div><div class="v">{format_dt(record.get('last_login_at'))}</div>
            <div class="k">Password changed</div><div class="v">{format_dt(record.get('password_changed_at'))}</div>
            <div class="k">Member since</div><div class="v">{format_dt(record.get('created_at'))}</div>
            </div></div>""",
            unsafe_allow_html=True,
        )

    with right:
        section_title("Change password")
        with st.form("change_password", clear_on_submit=True):
            current = st.text_input("Current password", type="password", autocomplete="current-password")
            new = st.text_input("New password", type="password", max_chars=128, autocomplete="new-password")
            confirm = st.text_input("Confirm new password", type="password", max_chars=128,
                                    autocomplete="new-password")
            st.caption("At least 8 characters with uppercase, lowercase, a number and a special character. "
                       "You will be signed out after the change.")
            if st.form_submit_button("Change password", type="primary", width="stretch"):
                ok, message = authentication.change_password(
                    user["user_id"], current, new, confirm, session.client_ip()
                )
                if ok:
                    session.logout(message)
                    st.rerun()
                else:
                    st.error(message)
