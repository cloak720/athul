from contextlib import contextmanager

import pytest

from modules import alert_manager

ANALYST = {"user_id": 3, "username": "analyst1"}


class FakeCursor:
    def __init__(self, current_status):
        self.current_status = current_status
        self.statements = []
        self._result = None

    def execute(self, query, params=()):
        self.statements.append((query, params))
        if query.startswith("SELECT status"):
            self._result = {"status": self.current_status} if self.current_status else None

    def fetchone(self):
        return self._result


@pytest.fixture
def fake_db(monkeypatch):
    holder = {}

    def make(status):
        cursor = FakeCursor(status)
        holder["cursor"] = cursor

        @contextmanager
        def transaction():
            yield cursor

        monkeypatch.setattr(alert_manager.db, "transaction", transaction)
        monkeypatch.setattr(alert_manager.audit, "log_action",
                            lambda *a, **k: holder.setdefault("audit", []).append((a, k)))
        return cursor

    holder["make"] = make
    return holder


def test_status_update_records_investigation_and_user(fake_db):
    cursor = fake_db["make"]("NEW")
    ok, message = alert_manager.update_alert_status(12, "INVESTIGATING", ANALYST, "Looking into it")
    assert ok, message
    update = next(p for q, p in cursor.statements if q.startswith("UPDATE security_alerts"))
    assert update[0] == "INVESTIGATING" and update[1] == ANALYST["user_id"] and update[3] == 12
    insert = next(p for q, p in cursor.statements if q.startswith("INSERT INTO alert_investigations"))
    assert insert[:5] == (12, 3, "NEW", "INVESTIGATING", "Looking into it")
    assert fake_db["audit"][0][0][0] == "ALERT_STATUS_CHANGED"


def test_closing_requires_a_note(fake_db):
    fake_db["make"]("INVESTIGATING")
    ok, message = alert_manager.update_alert_status(12, "RESOLVED", ANALYST, "")
    assert not ok and "note" in message.lower()


def test_false_positive_with_note(fake_db):
    fake_db["make"]("NEW")
    ok, _ = alert_manager.update_alert_status(5, "FALSE_POSITIVE", ANALYST, "Known pentest window")
    assert ok


def test_invalid_status_rejected(fake_db):
    fake_db["make"]("NEW")
    ok, _ = alert_manager.update_alert_status(5, "DELETED", ANALYST, "x")
    assert not ok


def test_missing_alert(fake_db):
    fake_db["make"](None)
    ok, message = alert_manager.update_alert_status(404, "INVESTIGATING", ANALYST)
    assert not ok and "not found" in message.lower()


def test_add_note_keeps_status(fake_db):
    cursor = fake_db["make"]("INVESTIGATING")
    ok, _ = alert_manager.add_investigation_note(5, ANALYST, "Contacted the account owner")
    assert ok
    insert = next(p for q, p in cursor.statements if q.startswith("INSERT INTO alert_investigations"))
    assert insert[2] == insert[3] == "INVESTIGATING"
