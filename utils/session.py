"""Session handling on top of st.session_state."""

from __future__ import annotations

from datetime import datetime, timedelta

import streamlit as st

from config import get_settings
from utils.helpers import normalize_ip

SESSION_USER_KEY = "sentinel_user"
SESSION_ACTIVITY_KEY = "sentinel_last_activity"


def client_ip() -> str:
    """Best-effort client IP for the current browser session."""
    try:
        if get_settings().trust_proxy_headers:
            forwarded = st.context.headers.get("X-Forwarded-For")
            if forwarded:
                return normalize_ip(forwarded)
        return normalize_ip(getattr(st.context, "ip_address", None))
    except Exception:
        return "127.0.0.1"


def client_user_agent() -> str | None:
    try:
        return st.context.headers.get("User-Agent")
    except Exception:
        return None


def login_user(user: dict) -> None:
    # Start from a clean state so nothing from a previous session leaks in.
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.session_state[SESSION_USER_KEY] = {
        "user_id": user["user_id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "email": user["email"],
        "role": user["role"],
    }
    st.session_state[SESSION_ACTIVITY_KEY] = datetime.now()


def logout(message: str | None = None) -> None:
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    if message:
        st.session_state["flash"] = message


def current_user() -> dict | None:
    """Return the signed-in user, enforcing idle timeout and re-checking the
    account in the database so disabled users or role changes apply at once."""
    user = st.session_state.get(SESSION_USER_KEY)
    if not user:
        return None
    last = st.session_state.get(SESSION_ACTIVITY_KEY, datetime.now())
    if datetime.now() - last > timedelta(minutes=get_settings().session_timeout_minutes):
        logout("Your session expired after a period of inactivity. Please sign in again.")
        return None

    from modules.authentication import get_user_by_id

    fresh = get_user_by_id(user["user_id"])
    if not fresh or not fresh["is_active"]:
        logout("Your account is no longer active.")
        return None
    user.update(role=fresh["role"], full_name=fresh["full_name"], email=fresh["email"])
    st.session_state[SESSION_ACTIVITY_KEY] = datetime.now()
    return user


def is_admin(user: dict | None) -> bool:
    return bool(user) and user.get("role") == "ADMIN"


def require_user() -> dict:
    user = current_user()
    if not user:
        st.rerun()
    return user


def require_admin() -> dict:
    user = require_user()
    if not is_admin(user):
        st.error("This page is restricted to administrators.")
        st.stop()
    return user


def include_simulated() -> bool:
    return bool(st.session_state.get("include_simulated", True))
