"""Sign-in, forgot-password and reset-password screens."""

from __future__ import annotations

from html import escape

import streamlit as st

from config import APP_TAGLINE, get_settings
from modules import authentication
from utils import session
from utils.styling import LOGO_SVG

AUTH_VIEW_KEY = "auth_view"


def _brand(subtitle: str = APP_TAGLINE) -> None:
    st.markdown(
        f'<div class="login-brand">{LOGO_SVG}<h1>SENTINEL</h1><p>{escape(subtitle)}</p></div>',
        unsafe_allow_html=True,
    )


def _centered():
    _, col, _ = st.columns([1, 1.15, 1])
    return col


def _set_view(view: str) -> None:
    st.session_state[AUTH_VIEW_KEY] = view


def render() -> None:
    view = st.session_state.get(AUTH_VIEW_KEY, "login")
    if view == "forgot":
        render_forgot()
    elif view == "token":
        render_token_entry()
    else:
        render_login()


def render_login() -> None:
    _brand()
    with _centered():
        flash = st.session_state.pop("flash", None)
        if flash:
            st.info(flash)

        if not authentication.admin_exists():
            st.warning(
                "No administrator account exists yet. Create one from a terminal in the project folder:\n\n"
                "`python -m database.initialize_db --create-admin`"
            )

        with st.form("login_form", clear_on_submit=False):
            st.markdown("##### Sign in to the console")
            username = st.text_input("Username", max_chars=100, autocomplete="username")
            password = st.text_input("Password", type="password", max_chars=128, autocomplete="current-password")
            submitted = st.form_submit_button("Sign in", type="primary", width="stretch")

        if submitted:
            with st.spinner("Verifying credentials..."):
                result = authentication.authenticate(
                    username, password, session.client_ip(), session.client_user_agent()
                )
            if result.success:
                session.login_user(result.user)
                st.rerun()
            else:
                st.error(result.message)

        if st.button("Forgot Password?", type="tertiary", key="forgot_link"):
            _set_view("forgot")
            st.rerun()

        st.markdown(
            '<div class="login-foot">Every sign-in attempt on this console is recorded and analysed.<br>'
            "Authorised personnel only.</div>",
            unsafe_allow_html=True,
        )


def render_forgot() -> None:
    _brand("Account recovery")
    settings = get_settings()
    with _centered():
        with st.form("forgot_form"):
            st.markdown("##### Forgot your password?")
            st.caption(
                f"Enter the email address registered to your account. If it matches an active "
                f"account, a single-use reset link valid for {settings.reset_token_minutes} minutes is issued."
            )
            email = st.text_input("Email address", max_chars=255, autocomplete="email")
            submitted = st.form_submit_button("Send reset link", type="primary", width="stretch")

        if submitted:
            result = authentication.request_password_reset(email, session.client_ip())
            if result.error and not result.message:
                st.error(result.error)
            else:
                st.success(result.message)
                if result.email_sent:
                    st.caption("Check your inbox (and spam folder) for the reset email.")
                if result.error:
                    st.error(result.error)
                if result.dev_reset_link:
                    st.markdown(
                        '<div class="dev-box"><b>DEVELOPMENT / DEMONSTRATION MODE</b><br>'
                        "SMTP email is not configured, so the reset link is shown here instead of being "
                        "emailed. This is disabled automatically when APP_ENV=production or when SMTP is "
                        f"configured.<br><br>{escape(result.dev_reset_link)}</div>",
                        unsafe_allow_html=True,
                    )
                    st.link_button("Open reset link", result.dev_reset_link, width="stretch")
                elif not settings.smtp.is_configured() and not result.email_sent:
                    st.caption("Email delivery is not configured on this server. Contact an administrator.")

        col1, col2 = st.columns(2)
        if col1.button("Back to sign in", type="tertiary", icon=":material/arrow_back:"):
            _set_view("login")
            st.rerun()
        if col2.button("I have a reset token", type="tertiary"):
            _set_view("token")
            st.rerun()


def render_token_entry() -> None:
    """Paste a token by hand (for when the link cannot be opened directly)."""
    _brand("Reset password")
    with _centered():
        token = st.text_input("Reset token", type="password", help="The value after reset_token= in the link.")
        if token:
            _reset_form(token.strip())
        if st.button("Back to sign in", type="tertiary", icon=":material/arrow_back:"):
            _set_view("login")
            st.rerun()


def render_reset_from_link() -> None:
    _brand("Reset password")
    token = st.query_params.get("reset_token", "")
    with _centered():
        _reset_form(token)
        if st.button("Back to sign in", type="tertiary", icon=":material/arrow_back:"):
            st.query_params.clear()
            _set_view("login")
            st.rerun()


def _reset_form(token: str) -> None:
    state, user = authentication.check_reset_token(token)
    if state != "VALID":
        st.error(authentication.TOKEN_STATE_MESSAGES[state])
        if st.button("Request a new link", type="primary", width="stretch"):
            st.query_params.clear()
            _set_view("forgot")
            st.rerun()
        return

    with st.form("reset_form"):
        st.markdown(f"##### Choose a new password for **{escape(user['username'])}**")
        st.caption(
            "At least 8 characters with uppercase and lowercase letters, a number and a special character."
        )
        new_password = st.text_input("New password", type="password", max_chars=128, autocomplete="new-password")
        confirm = st.text_input("Confirm new password", type="password", max_chars=128, autocomplete="new-password")
        submitted = st.form_submit_button("Reset password", type="primary", width="stretch")

    if submitted:
        ok, message = authentication.reset_password_with_token(token, new_password, confirm, session.client_ip())
        if ok:
            st.query_params.clear()
            session.logout(message)
            st.rerun()
        else:
            st.error(message)
