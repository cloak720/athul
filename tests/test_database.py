"""
Database tests.

The unit tests below need no server. The integration tests run only when
SENTINEL_INTEGRATION_DB names a throw-away database, for example:

    $env:SENTINEL_INTEGRATION_DB = "sentinel_test"
    pytest -m integration -v

They use the DB_HOST / DB_PORT / DB_USER / DB_PASSWORD from your .env,
create that database, run the full flow and drop it again afterwards.
"""

import os
import re
from datetime import datetime, timedelta

import pytest

from database import connection, initialize_db


# --- unit tests ----------------------------------------------------------------

def test_schema_defines_all_required_tables():
    statements = initialize_db.load_schema_statements()
    created = {re.search(r"CREATE TABLE IF NOT EXISTS (\w+)", s).group(1) for s in statements}
    assert set(initialize_db.REQUIRED_TABLES) <= created


def test_schema_statements_are_clean():
    statements = initialize_db.load_schema_statements()
    for statement in statements:
        assert not statement.upper().startswith(("CREATE DATABASE", "USE "))
        assert "ENGINE=InnoDB" in statement
        assert "--" not in statement


def test_schema_has_foreign_keys_and_indexes():
    sql = initialize_db.SCHEMA_PATH.read_text(encoding="utf-8")
    for fk in ("fk_login_user", "fk_alert_rule", "fk_alert_events_alert", "fk_alert_events_event",
               "fk_investigation_alert", "fk_reset_user", "fk_audit_user"):
        assert fk in sql
    for index in ("idx_login_ip_time", "idx_login_user_time", "idx_alert_dedup", "uq_users_username"):
        assert index in sql
    assert "password_hash" in sql and re.search(r"\bpassword\s+VARCHAR", sql) is None


def test_placeholders():
    assert connection.placeholders(3) == "%s, %s, %s"
    with pytest.raises(ValueError):
        connection.placeholders(0)


def test_missing_credentials_raise_friendly_error(monkeypatch):
    from config import reload_config

    monkeypatch.setenv("DB_USER", "")
    reload_config()
    with pytest.raises(connection.DatabaseError, match="DB_USER"):
        connection.connection_kwargs()


def test_error_messages_are_actionable():
    class FakeError(Exception):
        def __init__(self, errno):
            self.errno = errno

    assert "DB_PASSWORD" in connection.describe_error(FakeError(1045))
    assert "initialize_db" in connection.describe_error(FakeError(1049))
    assert "running" in connection.describe_error(FakeError(2003))


def test_unreachable_server_reports_database_error(monkeypatch):
    from config import reload_config

    monkeypatch.setenv("DB_HOST", "127.0.0.1")
    monkeypatch.setenv("DB_PORT", "1")
    monkeypatch.setenv("DB_CONNECT_TIMEOUT", "2")
    reload_config()
    connection.reset_pool()
    ok, message = connection.check_connection()
    connection.reset_pool()
    assert not ok and message


# --- integration tests -----------------------------------------------------------

INTEGRATION_DB = os.getenv("SENTINEL_INTEGRATION_DB", "")


@pytest.fixture(scope="module")
def live_db():
    if not INTEGRATION_DB:
        pytest.skip("Set SENTINEL_INTEGRATION_DB to run MySQL integration tests")
    if not re.match(r"^[A-Za-z0-9_]+$", INTEGRATION_DB) or INTEGRATION_DB == "sentinel_db":
        pytest.skip("SENTINEL_INTEGRATION_DB must be a separate throw-away database name")

    from config import reload_config

    old_name = os.environ.get("DB_NAME")
    os.environ["DB_NAME"] = INTEGRATION_DB
    reload_config()
    connection.reset_pool()
    initialize_db.initialize(create_db=True)
    yield
    conn = connection.open_server_connection()
    cursor = conn.cursor()
    cursor.execute(f"DROP DATABASE IF EXISTS `{INTEGRATION_DB}`")
    cursor.close()
    conn.close()
    connection.reset_pool()
    if old_name is None:
        os.environ.pop("DB_NAME", None)
    else:
        os.environ["DB_NAME"] = old_name
    reload_config()


@pytest.fixture
def same_config(live_db):
    # The autouse fixture reloads config from the environment, which still
    # points at the integration database while live_db is active.
    yield


@pytest.mark.integration
def test_tables_created(same_config):
    assert initialize_db.missing_tables() == []
    rules = connection.fetch_all("SELECT rule_id FROM detection_rules")
    assert len(rules) == 5


@pytest.mark.integration
def test_auth_flow_and_detection(same_config):
    from modules import alert_manager, authentication, detection_engine

    ok, message = authentication.create_user("it_admin", "it_admin@example.com", "IT Admin", "ADMIN", "Integr8!onPass")
    assert ok, message
    stored = connection.fetch_one("SELECT password_hash FROM users WHERE username = %s", ("it_admin",))
    assert stored["password_hash"].startswith("$2b$")

    for _ in range(5):
        result = authentication.authenticate("it_admin", "wrong-password", "203.0.113.200")
        assert not result.success
    result = authentication.authenticate("it_admin", "Integr8!onPass", "203.0.113.200")
    assert result.success

    rows = connection.fetch_all(
        "SELECT event_type FROM login_activity WHERE ip_address = %s ORDER BY event_id", ("203.0.113.200",)
    )
    assert [r["event_type"] for r in rows] == ["INVALID_PASSWORD"] * 5 + ["LOGIN_SUCCESS"]

    alerts = alert_manager.get_alerts(ip_search="203.0.113.200")
    assert {detection_engine.BRUTE_FORCE, detection_engine.SUSPICIOUS_SUCCESS} <= set(alerts["rule_id"])

    before = len(alert_manager.get_alerts())
    detection_engine.run_detection(full=True)
    assert len(alert_manager.get_alerts()) == before  # no duplicates on re-analysis

    admin = authentication.get_user_by_username("it_admin")
    alert_id = int(alerts.iloc[0]["alert_id"])
    ok, _ = alert_manager.update_alert_status(alert_id, "RESOLVED", admin, "Integration test")
    assert ok
    assert alert_manager.get_alert(alert_id)["status"] == "RESOLVED"
    assert len(alert_manager.get_investigations(alert_id)) == 1


@pytest.mark.integration
def test_password_reset_flow(same_config):
    from modules import authentication

    if not authentication.get_user_by_username("it_reset"):
        authentication.create_user("it_reset", "it_reset@example.com", "Reset User", "ANALYST", "Initi4l!Pass")
    result = authentication.request_password_reset("it_reset@example.com", "127.0.0.1")
    assert result.dev_reset_link, "run integration tests with APP_ENV=development and SMTP unset"
    token = result.dev_reset_link.split("reset_token=")[1]

    stored = connection.fetch_one(
        "SELECT token_hash FROM password_reset_tokens t JOIN users u ON u.user_id = t.user_id "
        "WHERE u.username = %s ORDER BY t.token_id DESC LIMIT 1", ("it_reset",))
    assert stored["token_hash"] == authentication.hash_token(token) != token

    ok, message = authentication.reset_password_with_token(token, "N3w!Password", "N3w!Password", "127.0.0.1")
    assert ok, message
    assert authentication.authenticate("it_reset", "N3w!Password", "127.0.0.1").success
    ok, message = authentication.reset_password_with_token(token, "An0ther!Pass", "An0ther!Pass")
    assert not ok and "already been used" in message

    connection.execute(
        "UPDATE password_reset_tokens SET used_at = NULL, expires_at = %s WHERE token_hash = %s",
        (datetime.now() - timedelta(minutes=1), authentication.hash_token(token)),
    )
    assert authentication.check_reset_token(token)[0] == "EXPIRED"
    assert connection.fetch_value(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'PASSWORD_RESET_COMPLETED'") >= 1


@pytest.mark.integration
def test_demo_data_load_and_clear(same_config):
    from modules import authentication, reports
    from utils import sample_data

    admin = authentication.get_user_by_username("it_admin") or {"user_id": None, "username": "it"}
    result = sample_data.load_demo_data(admin, seed=5)
    assert result.events_created > 50
    rule_counts = connection.fetch_all(
        "SELECT rule_id, COUNT(*) AS n FROM security_alerts WHERE involves_simulated = 1 GROUP BY rule_id")
    assert {r["rule_id"] for r in rule_counts} == set(sample_data.SCENARIO_RULES.values())

    stats = reports.get_summary_stats()
    assert stats["simulated"] == result.events_created
    assert not reports.export_login_logs().empty

    users_before = connection.fetch_value("SELECT COUNT(*) FROM users")
    events, _ = sample_data.clear_simulated_data(admin)
    assert events == result.events_created
    assert connection.fetch_value("SELECT COUNT(*) FROM login_activity WHERE is_simulated = 1") == 0
    assert connection.fetch_value("SELECT COUNT(*) FROM users") == users_before
    assert connection.fetch_value("SELECT COUNT(*) FROM detection_rules") == 5
