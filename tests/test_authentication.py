from datetime import datetime, timedelta

import pytest

from modules import authentication


@pytest.fixture(scope="module")
def known_hash():
    return authentication.hash_password("Corr3ct!Horse")


@pytest.fixture
def recorder(monkeypatch):
    """Capture login events and silence audit/database writes."""
    events = []

    def fake_record(username, ip_address, event_type, user_agent=None, user_id=None, **kwargs):
        events.append({"username": username, "ip": ip_address, "event_type": event_type, "user_id": user_id})
        return len(events)

    monkeypatch.setattr(authentication.login_monitor, "record_login_event", fake_record)
    monkeypatch.setattr(authentication.audit, "log_action", lambda *a, **k: None)
    monkeypatch.setattr(authentication.db, "execute", lambda *a, **k: 1)
    return events


def _user(password_hash, active=True):
    return {
        "user_id": 7, "username": "analyst1", "email": "analyst1@example.com", "full_name": "Test Analyst",
        "role": "ANALYST", "is_active": 1 if active else 0, "last_login_at": None,
        "password_changed_at": None, "created_at": datetime.now(), "password_hash": password_hash,
    }


# --- hashing -----------------------------------------------------------------

def test_hash_is_bcrypt_and_salted():
    first = authentication.hash_password("S3cure!pass")
    second = authentication.hash_password("S3cure!pass")
    assert first.startswith("$2b$")
    assert first != second
    assert "S3cure!pass" not in first


def test_verify_password(known_hash):
    assert authentication.verify_password("Corr3ct!Horse", known_hash)
    assert not authentication.verify_password("wrong", known_hash)
    assert not authentication.verify_password("", known_hash)
    assert not authentication.verify_password("Corr3ct!Horse", "not-a-hash")
    assert not authentication.verify_password("Corr3ct!Horse", None)


@pytest.mark.parametrize("password,ok", [
    ("Str0ng!Pass", True),
    ("short1!", False),
    ("alllowercase1!", False),
    ("ALLUPPERCASE1!", False),
    ("NoNumbers!!", False),
    ("NoSpecial123", False),
])
def test_password_strength(password, ok):
    assert (authentication.validate_password_strength(password) == []) is ok


def test_password_must_not_contain_username():
    assert authentication.validate_password_strength("Analyst1!xyz", "analyst1")


# --- authentication ----------------------------------------------------------

def test_successful_authentication(monkeypatch, recorder, known_hash):
    monkeypatch.setattr(authentication, "get_user_by_username", lambda u: _user(known_hash))
    result = authentication.authenticate("analyst1", "Corr3ct!Horse", "10.0.0.5", "pytest")
    assert result.success
    assert "password_hash" not in result.user
    assert recorder == [{"username": "analyst1", "ip": "10.0.0.5", "event_type": "LOGIN_SUCCESS", "user_id": 7}]


def test_wrong_password_is_logged(monkeypatch, recorder, known_hash):
    monkeypatch.setattr(authentication, "get_user_by_username", lambda u: _user(known_hash))
    result = authentication.authenticate("analyst1", "guess", "203.0.113.9")
    assert not result.success
    assert result.message == authentication.GENERIC_LOGIN_ERROR
    assert recorder[0]["event_type"] == "INVALID_PASSWORD"
    assert recorder[0]["ip"] == "203.0.113.9"


def test_unknown_username_is_logged_with_same_message(monkeypatch, recorder):
    monkeypatch.setattr(authentication, "get_user_by_username", lambda u: None)
    result = authentication.authenticate("ghost", "whatever", "203.0.113.9")
    assert not result.success
    assert result.message == authentication.GENERIC_LOGIN_ERROR
    assert recorder[0]["event_type"] == "INVALID_USERNAME"
    assert recorder[0]["username"] == "ghost"


def test_disabled_account_is_logged(monkeypatch, recorder, known_hash):
    monkeypatch.setattr(authentication, "get_user_by_username", lambda u: _user(known_hash, active=False))
    result = authentication.authenticate("analyst1", "Corr3ct!Horse", "10.0.0.5")
    assert not result.success
    assert recorder[0]["event_type"] == "ACCOUNT_DISABLED"


def test_disabled_status_not_revealed_without_correct_password(monkeypatch, recorder, known_hash):
    monkeypatch.setattr(authentication, "get_user_by_username", lambda u: _user(known_hash, active=False))
    result = authentication.authenticate("analyst1", "bad", "10.0.0.5")
    assert result.message == authentication.GENERIC_LOGIN_ERROR
    assert recorder[0]["event_type"] == "INVALID_PASSWORD"


def test_blank_credentials_are_rejected_without_logging(recorder):
    result = authentication.authenticate("", "", "10.0.0.5")
    assert not result.success
    assert recorder == []


# --- password reset ----------------------------------------------------------

def test_token_hash_is_sha256_hex():
    hashed = authentication.hash_token("abc")
    assert len(hashed) == 64
    assert hashed == authentication.hash_token("abc")
    assert hashed != authentication.hash_token("abd")


@pytest.mark.parametrize("row,expected", [
    (None, "INVALID"),
    ({"token_id": 1, "expires_at": datetime.now() + timedelta(minutes=10), "used_at": None,
      "user_id": 7, "username": "a", "full_name": "A", "is_active": 1}, "VALID"),
    ({"token_id": 1, "expires_at": datetime.now() - timedelta(minutes=1), "used_at": None,
      "user_id": 7, "username": "a", "full_name": "A", "is_active": 1}, "EXPIRED"),
    ({"token_id": 1, "expires_at": datetime.now() + timedelta(minutes=10), "used_at": datetime.now(),
      "user_id": 7, "username": "a", "full_name": "A", "is_active": 1}, "USED"),
    ({"token_id": 1, "expires_at": datetime.now() + timedelta(minutes=10), "used_at": None,
      "user_id": 7, "username": "a", "full_name": "A", "is_active": 0}, "INVALID"),
])
def test_check_reset_token_states(monkeypatch, row, expected):
    captured = {}

    def fake_fetch_one(query, params):
        captured["params"] = params
        return row

    monkeypatch.setattr(authentication.db, "fetch_one", fake_fetch_one)
    state, _ = authentication.check_reset_token("raw-token-value")
    assert state == expected
    # Only the hash of the token is ever sent to the database.
    assert captured["params"] == (authentication.hash_token("raw-token-value"),)


def test_reset_request_for_unknown_email_is_generic(monkeypatch):
    monkeypatch.setattr(authentication, "get_user_by_email", lambda e: None)
    monkeypatch.setattr(authentication.audit, "log_action", lambda *a, **k: None)
    result = authentication.request_password_reset("nobody@example.com")
    assert result.message == authentication.GENERIC_RESET_MESSAGE
    assert result.dev_reset_link is None


def test_reset_rejects_mismatched_passwords(monkeypatch):
    monkeypatch.setattr(authentication, "check_reset_token",
                        lambda t: ("VALID", {"token_id": 1, "user_id": 7, "username": "analyst1"}))
    ok, message = authentication.reset_password_with_token("t", "Str0ng!Pass", "Different1!")
    assert not ok and "match" in message


def test_reset_rejects_expired_token(monkeypatch):
    monkeypatch.setattr(authentication, "check_reset_token", lambda t: ("EXPIRED", None))
    monkeypatch.setattr(authentication.audit, "log_action", lambda *a, **k: None)
    ok, message = authentication.reset_password_with_token("t", "Str0ng!Pass", "Str0ng!Pass")
    assert not ok and "expired" in message


def test_dev_reset_link_never_in_production(monkeypatch):
    from config import get_settings, reload_config

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SHOW_DEV_RESET_LINK", "true")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    reload_config()
    assert not get_settings().dev_reset_link_allowed
