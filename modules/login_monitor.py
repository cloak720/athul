"""
Recording and querying of authentication events.

Every login attempt made through Sentinel's own sign-in form is recorded
here, and so is simulated activity created by administrators for testing.
Simulated events always carry is_simulated = 1.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Iterable, Sequence

import pandas as pd

from database import connection as db
from modules import detection_engine
from utils.helpers import clean_text, day_bounds, normalize_ip, rows_to_df

logger = logging.getLogger(__name__)

EVENT_TYPES = {
    "LOGIN_SUCCESS": ("SUCCESS", None),
    "INVALID_USERNAME": ("FAILED", "Invalid username"),
    "INVALID_PASSWORD": ("FAILED", "Invalid password"),
    "ACCOUNT_DISABLED": ("FAILED", "Account disabled"),
}

EVENT_TYPE_LABELS = {
    "LOGIN_SUCCESS": "Successful login",
    "INVALID_USERNAME": "Invalid username",
    "INVALID_PASSWORD": "Invalid password",
    "ACCOUNT_DISABLED": "Account disabled",
}

ACTIVITY_COLUMNS = [
    "event_id", "event_time", "username", "ip_address", "status", "event_type",
    "failure_reason", "risk_level", "detection_status", "is_simulated", "user_agent",
]

# Window used for the quick risk estimate made when an event is stored.
RISK_WINDOW = timedelta(minutes=10)


@dataclass
class LoginEvent:
    username: str
    ip_address: str
    event_type: str
    event_time: datetime
    user_agent: str | None = None
    user_id: int | None = None
    is_simulated: bool = False
    failure_reason: str | None = None

    @property
    def status(self) -> str:
        return EVENT_TYPES[self.event_type][0]

    def reason(self) -> str | None:
        if self.status == "SUCCESS":
            return None
        return self.failure_reason or EVENT_TYPES[self.event_type][1]


def compute_risk(event: LoginEvent, recent: Sequence[dict]) -> str:
    """Quick per-event risk estimate made at insert time.

    `recent` holds earlier events (dicts with username, ip_address, status,
    event_time). The detection engine may raise the level later if the event
    becomes part of an alert.
    """
    since = event.event_time - RISK_WINDOW
    window = [r for r in recent if since <= r["event_time"] <= event.event_time]
    if event.status == "SUCCESS":
        prior_failures = sum(
            1 for r in window
            if r["username"] == event.username and r["status"] == "FAILED"
            and r["event_time"] >= event.event_time - timedelta(minutes=5)
        )
        return "MEDIUM" if prior_failures >= 3 else "LOW"

    ip_failures = 1 + sum(1 for r in window if r["ip_address"] == event.ip_address and r["status"] == "FAILED")
    user_failures = 1 + sum(1 for r in window if r["username"] == event.username and r["status"] == "FAILED")
    if ip_failures >= 5 or user_failures >= 5:
        return "HIGH"
    if ip_failures >= 3 or user_failures >= 3 or event.event_type == "ACCOUNT_DISABLED":
        return "MEDIUM"
    return "LOW"


def _recent_events(start: datetime, end: datetime) -> list[dict]:
    return db.fetch_all(
        "SELECT username, ip_address, status, event_time FROM login_activity "
        "WHERE event_time >= %s AND event_time <= %s",
        (start, end),
    )


def _user_ids(usernames: Iterable[str]) -> dict[str, int]:
    names = sorted({u for u in usernames if u})
    if not names:
        return {}
    rows = db.fetch_all(
        f"SELECT user_id, username FROM users WHERE username IN ({db.placeholders(len(names))})",
        names,
    )
    return {r["username"]: int(r["user_id"]) for r in rows}


def _prepare(event: LoginEvent) -> LoginEvent:
    if event.event_type not in EVENT_TYPES:
        raise ValueError(f"Unknown event type: {event.event_type}")
    event.username = clean_text(event.username, 100) or "(blank)"
    event.ip_address = normalize_ip(event.ip_address)
    event.user_agent = clean_text(event.user_agent, 500) or None
    return event


def record_events(events: Sequence[LoginEvent], run_detection: bool = True) -> list[int]:
    """Store events (in time order) and optionally run detection on them."""
    events = sorted((_prepare(e) for e in events), key=lambda e: e.event_time)
    if not events:
        return []

    ids_by_name = _user_ids(e.username for e in events if e.user_id is None)
    recent = _recent_events(events[0].event_time - RISK_WINDOW, events[-1].event_time)

    inserted: list[int] = []
    with db.transaction() as cur:
        for event in events:
            risk = compute_risk(event, recent)
            cur.execute(
                "INSERT INTO login_activity (user_id, username, ip_address, event_time, status, "
                "event_type, failure_reason, user_agent, risk_level, detection_status, is_simulated) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'PENDING', %s)",
                (
                    event.user_id if event.user_id is not None else ids_by_name.get(event.username),
                    event.username, event.ip_address, event.event_time, event.status,
                    event.event_type, event.reason(), event.user_agent, risk,
                    int(event.is_simulated),
                ),
            )
            inserted.append(int(cur.lastrowid))
            recent.append({
                "username": event.username, "ip_address": event.ip_address,
                "status": event.status, "event_time": event.event_time,
            })

    if run_detection:
        try:
            detection_engine.run_detection(since=events[0].event_time)
        except db.DatabaseError:
            logger.exception("Detection run failed after recording events")
    return inserted


def record_login_event(
    username: str,
    ip_address: str,
    event_type: str,
    user_agent: str | None = None,
    user_id: int | None = None,
    is_simulated: bool = False,
    event_time: datetime | None = None,
    run_detection: bool = True,
) -> int:
    event = LoginEvent(
        username=username,
        ip_address=ip_address,
        event_type=event_type,
        event_time=event_time or datetime.now(),
        user_agent=user_agent,
        user_id=user_id,
        is_simulated=is_simulated,
    )
    return record_events([event], run_detection=run_detection)[0]


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

def build_filters(
    start: date | None = None,
    end: date | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    status: str | None = None,
    include_simulated: bool = True,
    risk_levels: Sequence[str] | None = None,
    table_alias: str = "",
) -> tuple[str, list]:
    """Return a WHERE clause and its parameters for login_activity filters.
    Only fixed column names appear in the SQL; user input goes to params."""
    p = f"{table_alias}." if table_alias else ""
    conditions: list[str] = []
    params: list = []
    start_dt, end_dt = day_bounds(start, end)
    if start_dt:
        conditions.append(f"{p}event_time >= %s")
        params.append(start_dt)
    if end_dt:
        conditions.append(f"{p}event_time < %s")
        params.append(end_dt)
    if username:
        conditions.append(f"{p}username LIKE %s")
        params.append(f"%{clean_text(username, 100)}%")
    if ip_address:
        conditions.append(f"{p}ip_address LIKE %s")
        params.append(f"%{clean_text(ip_address, 45)}%")
    if status in ("SUCCESS", "FAILED"):
        conditions.append(f"{p}status = %s")
        params.append(status)
    if not include_simulated:
        conditions.append(f"{p}is_simulated = 0")
    if risk_levels:
        conditions.append(f"{p}risk_level IN ({db.placeholders(len(risk_levels))})")
        params.extend(risk_levels)
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return where, params


def get_login_activity(limit: int = 1000, **filters) -> pd.DataFrame:
    where, params = build_filters(**filters)
    params.append(int(limit))
    rows = db.fetch_all(
        f"SELECT {', '.join(ACTIVITY_COLUMNS)} FROM login_activity {where} "
        "ORDER BY event_time DESC, event_id DESC LIMIT %s",
        params,
    )
    return rows_to_df(rows, ACTIVITY_COLUMNS)


def count_login_activity(**filters) -> int:
    where, params = build_filters(**filters)
    return int(db.fetch_value(f"SELECT COUNT(*) FROM login_activity {where}", params, 0))


def get_events_by_ids(event_ids: Sequence[int]) -> pd.DataFrame:
    if not event_ids:
        return rows_to_df([], ACTIVITY_COLUMNS)
    rows = db.fetch_all(
        f"SELECT {', '.join(ACTIVITY_COLUMNS)} FROM login_activity "
        f"WHERE event_id IN ({db.placeholders(len(event_ids))}) ORDER BY event_time",
        list(event_ids),
    )
    return rows_to_df(rows, ACTIVITY_COLUMNS)


def get_known_usernames(limit: int = 200) -> list[str]:
    rows = db.fetch_all(
        "SELECT username FROM login_activity GROUP BY username ORDER BY COUNT(*) DESC LIMIT %s",
        (limit,),
    )
    return [r["username"] for r in rows]


def get_known_ips(limit: int = 200) -> list[str]:
    rows = db.fetch_all(
        "SELECT ip_address FROM login_activity GROUP BY ip_address ORDER BY COUNT(*) DESC LIMIT %s",
        (limit,),
    )
    return [r["ip_address"] for r in rows]


def simulated_event_count() -> int:
    return int(db.fetch_value("SELECT COUNT(*) FROM login_activity WHERE is_simulated = 1", None, 0))
