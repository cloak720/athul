"""
Authentication, user management and password recovery.

Passwords are hashed with bcrypt. Every sign-in attempt through the app is
recorded in login_activity via the login monitor, which in turn triggers the
detection engine.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

import bcrypt
import pandas as pd

from config import get_settings
from database import connection as db
from modules import audit, login_monitor, notifications
from utils.helpers import (
    ROLES,
    clean_text,
    is_valid_email,
    is_valid_username,
    mask_email,
    rows_to_df,
)

logger = logging.getLogger(__name__)

BCRYPT_ROUNDS = 12
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_BYTES = 72  # bcrypt only uses the first 72 bytes
MAX_RESET_REQUESTS_PER_WINDOW = 3

GENERIC_LOGIN_ERROR = "Invalid username or password."
GENERIC_RESET_MESSAGE = (
    "If an active account is registered with that email address, "
    "a password reset link has been issued."
)

USER_COLUMNS = (
    "user_id, username, email, full_name, role, is_active, last_login_at, "
    "password_changed_at, created_at"
)

_dummy_hash: bytes | None = None


# ---------------------------------------------------------------------------
# Password hashing and policy
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    if not password:
        raise ValueError("Password must not be empty")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def _burn_time(password: str) -> None:
    """Spend the same bcrypt work for unknown usernames so response time
    does not reveal whether an account exists."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = bcrypt.hashpw(b"sentinel-timing-guard", bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    try:
        bcrypt.checkpw((password or "x").encode("utf-8"), _dummy_hash)
    except ValueError:
        pass


def validate_password_strength(password: str, username: str | None = None) -> list[str]:
    """Return a list of problems; an empty list means the password is acceptable."""
    problems = []
    password = password or ""
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"at least {MIN_PASSWORD_LENGTH} characters")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        problems.append(f"no more than {MAX_PASSWORD_BYTES} bytes")
    if not any(c.islower() for c in password):
        problems.append("a lowercase letter")
    if not any(c.isupper() for c in password):
        problems.append("an uppercase letter")
    if not any(c.isdigit() for c in password):
        problems.append("a number")
    if not any(not c.isalnum() for c in password):
        problems.append("a special character")
    if username and len(username) >= 3 and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


def describe_password_problems(problems: list[str]) -> str:
    return "Password needs " + ", ".join(problems) + "."


# ---------------------------------------------------------------------------
# User lookups
# ---------------------------------------------------------------------------

def get_user_by_username(username: str) -> dict | None:
    return db.fetch_one(
        f"SELECT {USER_COLUMNS}, password_hash FROM users WHERE username = %s",
        (clean_text(username, 50),),
    )


def get_user_by_id(user_id: int) -> dict | None:
    return db.fetch_one(f"SELECT {USER_COLUMNS} FROM users WHERE user_id = %s", (int(user_id),))


def get_user_by_email(email: str) -> dict | None:
    return db.fetch_one(
        f"SELECT {USER_COLUMNS} FROM users WHERE email = %s",
        (clean_text(email, 255).lower(),),
    )


def list_users() -> pd.DataFrame:
    rows = db.fetch_all(f"SELECT {USER_COLUMNS} FROM users ORDER BY role, username")
    return rows_to_df(rows, [c.strip() for c in USER_COLUMNS.split(",")])


def count_active_admins() -> int:
    return int(db.fetch_value(
        "SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND is_active = 1", None, 0
    ))


def admin_exists() -> bool:
    return count_active_admins() > 0


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------

@dataclass
class AuthResult:
    success: bool
    message: str
    user: dict | None = None
    event_id: int | None = None


def authenticate(username: str, password: str, ip_address: str, user_agent: str | None = None) -> AuthResult:
    """Check credentials and record the attempt in login_activity."""
    username = clean_text(username, 100)
    if not username or not password:
        return AuthResult(False, "Enter both username and password.")

    user = get_user_by_username(username) if len(username) <= 50 else None

    if user is None:
        _burn_time(password)
        event_id = login_monitor.record_login_event(username, ip_address, "INVALID_USERNAME", user_agent)
        return AuthResult(False, GENERIC_LOGIN_ERROR, event_id=event_id)

    if not verify_password(password, user["password_hash"]):
        event_id = login_monitor.record_login_event(
            user["username"], ip_address, "INVALID_PASSWORD", user_agent, user_id=user["user_id"]
        )
        return AuthResult(False, GENERIC_LOGIN_ERROR, event_id=event_id)

    if not user["is_active"]:
        event_id = login_monitor.record_login_event(
            user["username"], ip_address, "ACCOUNT_DISABLED", user_agent, user_id=user["user_id"]
        )
        return AuthResult(False, "This account is disabled. Contact an administrator.", event_id=event_id)

    event_id = login_monitor.record_login_event(
        user["username"], ip_address, "LOGIN_SUCCESS", user_agent, user_id=user["user_id"]
    )
    db.execute("UPDATE users SET last_login_at = %s WHERE user_id = %s", (datetime.now(), user["user_id"]))
    safe_user = {k: v for k, v in user.items() if k != "password_hash"}
    audit.log_action("LOGIN", safe_user, entity_type="session", ip_address=ip_address)
    return AuthResult(True, "Signed in.", user=safe_user, event_id=event_id)


# ---------------------------------------------------------------------------
# User management (administrators)
# ---------------------------------------------------------------------------

def create_user(
    username: str,
    email: str,
    full_name: str,
    role: str,
    password: str,
    created_by: dict | None = None,
    ip_address: str | None = None,
) -> tuple[bool, str]:
    username = clean_text(username, 50)
    email = clean_text(email, 255).lower()
    full_name = clean_text(full_name, 100)

    if not is_valid_username(username):
        return False, "Username must be 3-50 characters: letters, numbers, dot, dash or underscore."
    if not is_valid_email(email):
        return False, "Enter a valid email address."
    if len(full_name) < 2:
        return False, "Enter the user's full name."
    if role not in ROLES:
        return False, "Choose a valid role."
    problems = validate_password_strength(password, username)
    if problems:
        return False, describe_password_problems(problems)

    if db.fetch_one("SELECT user_id FROM users WHERE username = %s", (username,)):
        return False, "That username is already taken."
    if db.fetch_one("SELECT user_id FROM users WHERE email = %s", (email,)):
        return False, "That email address is already registered."

    now = datetime.now()
    user_id = db.execute(
        "INSERT INTO users (username, email, full_name, password_hash, role, is_active, "
        "password_changed_at, created_by) VALUES (%s, %s, %s, %s, %s, 1, %s, %s)",
        (username, email, full_name, hash_password(password), role, now,
         created_by.get("user_id") if created_by else None),
    )
    audit.log_action(
        "USER_CREATED", created_by, entity_type="user", entity_id=user_id,
        details={"username": username, "role": role}, ip_address=ip_address,
        username=None if created_by else "setup",
    )
    return True, f"User '{username}' created."


def set_user_active(user_id: int, active: bool, actor: dict, ip_address: str | None = None) -> tuple[bool, str]:
    target = get_user_by_id(user_id)
    if not target:
        return False, "User not found."
    if target["user_id"] == actor["user_id"] and not active:
        return False, "You cannot disable your own account."
    if not active and target["role"] == "ADMIN" and target["is_active"] and count_active_admins() <= 1:
        return False, "At least one active administrator is required."
    db.execute("UPDATE users SET is_active = %s WHERE user_id = %s", (int(active), user_id))
    audit.log_action(
        "USER_ENABLED" if active else "USER_DISABLED", actor, entity_type="user",
        entity_id=user_id, details={"username": target["username"]}, ip_address=ip_address,
    )
    return True, f"User '{target['username']}' {'enabled' if active else 'disabled'}."


def set_user_role(user_id: int, role: str, actor: dict, ip_address: str | None = None) -> tuple[bool, str]:
    if role not in ROLES:
        return False, "Choose a valid role."
    target = get_user_by_id(user_id)
    if not target:
        return False, "User not found."
    if target["role"] == role:
        return True, "Role unchanged."
    if target["user_id"] == actor["user_id"]:
        return False, "You cannot change your own role."
    if target["role"] == "ADMIN" and target["is_active"] and count_active_admins() <= 1:
        return False, "At least one active administrator is required."
    db.execute("UPDATE users SET role = %s WHERE user_id = %s", (role, user_id))
    audit.log_action(
        "USER_ROLE_CHANGED", actor, entity_type="user", entity_id=user_id,
        details={"username": target["username"], "from": target["role"], "to": role},
        ip_address=ip_address,
    )
    return True, f"'{target['username']}' is now {role}."


def admin_set_password(
    user_id: int, new_password: str, confirm_password: str, actor: dict, ip_address: str | None = None
) -> tuple[bool, str]:
    target = get_user_by_id(user_id)
    if not target:
        return False, "User not found."
    if new_password != confirm_password:
        return False, "The passwords do not match."
    problems = validate_password_strength(new_password, target["username"])
    if problems:
        return False, describe_password_problems(problems)
    _store_new_password(user_id, new_password)
    audit.log_action(
        "PASSWORD_SET_BY_ADMIN", actor, entity_type="user", entity_id=user_id,
        details={"username": target["username"]}, ip_address=ip_address,
    )
    return True, f"Password updated for '{target['username']}'."


def _store_new_password(user_id: int, new_password: str) -> None:
    now = datetime.now()
    with db.transaction() as cur:
        cur.execute(
            "UPDATE users SET password_hash = %s, password_changed_at = %s WHERE user_id = %s",
            (hash_password(new_password), now, user_id),
        )
        # Any outstanding reset links stop working once the password changes.
        cur.execute(
            "UPDATE password_reset_tokens SET used_at = %s WHERE user_id = %s AND used_at IS NULL",
            (now, user_id),
        )


def change_password(
    user_id: int, current_password: str, new_password: str, confirm_password: str,
    ip_address: str | None = None,
) -> tuple[bool, str]:
    """Self-service password change from the profile page."""
    user = db.fetch_one(
        "SELECT user_id, username, password_hash, is_active FROM users WHERE user_id = %s", (int(user_id),)
    )
    if not user or not user["is_active"]:
        return False, "Account not available."
    if not verify_password(current_password, user["password_hash"]):
        audit.log_action(
            "PASSWORD_CHANGE_FAILED", user, entity_type="user", entity_id=user_id,
            details={"reason": "wrong current password"}, ip_address=ip_address,
        )
        return False, "Your current password is incorrect."
    if new_password != confirm_password:
        return False, "The new passwords do not match."
    if verify_password(new_password, user["password_hash"]):
        return False, "The new password must be different from the current one."
    problems = validate_password_strength(new_password, user["username"])
    if problems:
        return False, describe_password_problems(problems)
    _store_new_password(user_id, new_password)
    audit.log_action("PASSWORD_CHANGED", user, entity_type="user", entity_id=user_id, ip_address=ip_address)
    return True, "Password changed. Please sign in again with your new password."


# ---------------------------------------------------------------------------
# Password recovery
# ---------------------------------------------------------------------------

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class ResetRequestResult:
    message: str
    email_sent: bool = False
    dev_reset_link: str | None = None
    error: str | None = None


def request_password_reset(email: str, ip_address: str | None = None) -> ResetRequestResult:
    """Create a single-use, time-limited reset token for the account with this
    email. The response is the same whether or not the account exists."""
    settings = get_settings()
    email = clean_text(email, 255).lower()
    if not is_valid_email(email):
        return ResetRequestResult(message="", error="Enter a valid email address.")

    user = get_user_by_email(email)
    if not user or not user["is_active"]:
        audit.log_action(
            "PASSWORD_RESET_REQUEST_IGNORED", None, username="(unknown)",
            details={"email": mask_email(email), "reason": "no active account"},
            ip_address=ip_address,
        )
        return ResetRequestResult(message=GENERIC_RESET_MESSAGE)

    now = datetime.now()
    window_start = now - timedelta(minutes=settings.reset_token_minutes)
    recent_requests = int(db.fetch_value(
        "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = %s AND created_at >= %s",
        (user["user_id"], window_start), 0,
    ))
    if recent_requests >= MAX_RESET_REQUESTS_PER_WINDOW:
        audit.log_action(
            "PASSWORD_RESET_RATE_LIMITED", user, entity_type="user", entity_id=user["user_id"],
            ip_address=ip_address,
        )
        return ResetRequestResult(message=GENERIC_RESET_MESSAGE)

    token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=settings.reset_token_minutes)
    with db.transaction() as cur:
        # Only the newest link is valid.
        cur.execute(
            "UPDATE password_reset_tokens SET used_at = %s WHERE user_id = %s AND used_at IS NULL",
            (now, user["user_id"]),
        )
        cur.execute(
            "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, requested_ip, created_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (user["user_id"], hash_token(token), expires_at, ip_address, now),
        )

    reset_link = f"{settings.app_base_url}/?reset_token={token}"
    result = ResetRequestResult(message=GENERIC_RESET_MESSAGE)
    delivery = "none"
    if settings.smtp.is_configured():
        try:
            notifications.send_password_reset_email(
                user["email"], user["full_name"], reset_link, settings.reset_token_minutes
            )
            result.email_sent = True
            delivery = "email"
        except notifications.EmailDeliveryError as exc:
            result.error = str(exc)
            delivery = "email_failed"
    elif settings.dev_reset_link_allowed:
        result.dev_reset_link = reset_link
        delivery = "development_display"

    audit.log_action(
        "PASSWORD_RESET_REQUESTED", user, entity_type="user", entity_id=user["user_id"],
        details={"delivery": delivery, "expires_at": expires_at.isoformat(timespec="seconds")},
        ip_address=ip_address,
    )
    return result


def check_reset_token(token: str) -> tuple[str, dict | None]:
    """Return (state, user) where state is VALID, INVALID, EXPIRED or USED."""
    token = (token or "").strip()
    if not token or len(token) > 200:
        return "INVALID", None
    row = db.fetch_one(
        "SELECT t.token_id, t.expires_at, t.used_at, u.user_id, u.username, u.full_name, u.is_active "
        "FROM password_reset_tokens t JOIN users u ON u.user_id = t.user_id "
        "WHERE t.token_hash = %s",
        (hash_token(token),),
    )
    if not row or not row["is_active"]:
        return "INVALID", None
    if row["used_at"] is not None:
        return "USED", None
    if row["expires_at"] < datetime.now():
        return "EXPIRED", None
    return "VALID", row


TOKEN_STATE_MESSAGES = {
    "INVALID": "This reset link is not valid. Request a new one.",
    "EXPIRED": "This reset link has expired. Request a new one.",
    "USED": "This reset link has already been used. Request a new one if needed.",
}


def reset_password_with_token(
    token: str, new_password: str, confirm_password: str, ip_address: str | None = None
) -> tuple[bool, str]:
    state, user = check_reset_token(token)
    if state != "VALID":
        audit.log_action(
            "PASSWORD_RESET_REJECTED", None, username="(token)",
            details={"reason": state.lower()}, ip_address=ip_address,
        )
        return False, TOKEN_STATE_MESSAGES[state]
    if new_password != confirm_password:
        return False, "The passwords do not match."
    problems = validate_password_strength(new_password, user["username"])
    if problems:
        return False, describe_password_problems(problems)

    now = datetime.now()
    with db.transaction() as cur:
        # Lock the token row and re-check it so it cannot be used twice.
        cur.execute(
            "SELECT used_at, expires_at FROM password_reset_tokens WHERE token_id = %s FOR UPDATE",
            (user["token_id"],),
        )
        locked = cur.fetchone()
        if not locked or locked["used_at"] is not None or locked["expires_at"] < now:
            return False, TOKEN_STATE_MESSAGES["USED"]
        cur.execute(
            "UPDATE users SET password_hash = %s, password_changed_at = %s WHERE user_id = %s",
            (hash_password(new_password), now, user["user_id"]),
        )
        cur.execute(
            "UPDATE password_reset_tokens SET used_at = %s WHERE user_id = %s AND used_at IS NULL",
            (now, user["user_id"]),
        )

    audit.log_action(
        "PASSWORD_RESET_COMPLETED", {"user_id": user["user_id"], "username": user["username"]},
        entity_type="user", entity_id=user["user_id"], ip_address=ip_address,
    )
    return True, "Your password has been reset. Sign in with your new password."
