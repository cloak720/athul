"""Security alert queries, status workflow and investigation notes."""

from __future__ import annotations

from datetime import date, datetime
from typing import Sequence

import pandas as pd

from database import connection as db
from modules import audit
from modules.login_monitor import ACTIVITY_COLUMNS
from utils.helpers import ALERT_STATUSES, SEVERITIES, clean_text, day_bounds, rows_to_df

ALERT_COLUMNS = [
    "alert_id", "rule_id", "rule_name", "title", "severity", "status", "source_ip",
    "affected_usernames", "description", "event_count", "window_start", "window_end",
    "detected_at", "updated_at", "updated_by", "involves_simulated",
]

MAX_NOTE_LENGTH = 2000


def _alert_select() -> str:
    return (
        "SELECT a.alert_id, a.rule_id, r.rule_name, a.title, a.severity, a.status, a.source_ip, "
        "a.affected_usernames, a.description, a.event_count, a.window_start, a.window_end, "
        "a.detected_at, a.updated_at, u.username AS updated_by, a.involves_simulated "
        "FROM security_alerts a "
        "JOIN detection_rules r ON r.rule_id = a.rule_id "
        "LEFT JOIN users u ON u.user_id = a.last_updated_by "
    )


def get_alerts(
    severities: Sequence[str] | None = None,
    statuses: Sequence[str] | None = None,
    ip_search: str | None = None,
    username_search: str | None = None,
    rule_ids: Sequence[str] | None = None,
    start: date | None = None,
    end: date | None = None,
    include_simulated: bool = True,
    limit: int = 1000,
) -> pd.DataFrame:
    conditions, params = [], []
    severities = [s for s in (severities or []) if s in SEVERITIES]
    statuses = [s for s in (statuses or []) if s in ALERT_STATUSES]
    if severities:
        conditions.append(f"a.severity IN ({db.placeholders(len(severities))})")
        params.extend(severities)
    if statuses:
        conditions.append(f"a.status IN ({db.placeholders(len(statuses))})")
        params.extend(statuses)
    if rule_ids:
        conditions.append(f"a.rule_id IN ({db.placeholders(len(rule_ids))})")
        params.extend(rule_ids)
    if ip_search:
        conditions.append("a.source_ip LIKE %s")
        params.append(f"%{clean_text(ip_search, 45)}%")
    if username_search:
        conditions.append("a.affected_usernames LIKE %s")
        params.append(f"%{clean_text(username_search, 100)}%")
    start_dt, end_dt = day_bounds(start, end)
    if start_dt:
        conditions.append("a.detected_at >= %s")
        params.append(start_dt)
    if end_dt:
        conditions.append("a.detected_at < %s")
        params.append(end_dt)
    if not include_simulated:
        conditions.append("a.involves_simulated = 0")
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    params.append(int(limit))
    rows = db.fetch_all(
        _alert_select() + where +
        " ORDER BY FIELD(a.status, 'NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'), "
        "FIELD(a.severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), a.detected_at DESC LIMIT %s",
        params,
    )
    return rows_to_df(rows, ALERT_COLUMNS)


def get_alert(alert_id: int) -> dict | None:
    return db.fetch_one(_alert_select() + "WHERE a.alert_id = %s", (int(alert_id),))


def get_alert_events(alert_id: int) -> pd.DataFrame:
    columns = ", ".join(f"l.{c}" for c in ACTIVITY_COLUMNS)
    rows = db.fetch_all(
        f"SELECT {columns} FROM alert_events ae "
        "JOIN login_activity l ON l.event_id = ae.event_id "
        "WHERE ae.alert_id = %s ORDER BY l.event_time, l.event_id",
        (int(alert_id),),
    )
    return rows_to_df(rows, ACTIVITY_COLUMNS)


def get_investigations(alert_id: int) -> pd.DataFrame:
    rows = db.fetch_all(
        "SELECT i.created_at, u.username AS analyst, i.previous_status, i.new_status, i.note "
        "FROM alert_investigations i LEFT JOIN users u ON u.user_id = i.user_id "
        "WHERE i.alert_id = %s ORDER BY i.created_at DESC, i.investigation_id DESC",
        (int(alert_id),),
    )
    return rows_to_df(rows, ["created_at", "analyst", "previous_status", "new_status", "note"])


def update_alert_status(
    alert_id: int,
    new_status: str,
    user: dict,
    note: str | None = None,
    ip_address: str | None = None,
) -> tuple[bool, str]:
    """Change an alert's status, store the note in the investigation trail
    and record who did it."""
    if new_status not in ALERT_STATUSES:
        return False, "Invalid alert status."
    note = clean_text(note, MAX_NOTE_LENGTH) if note else ""
    if new_status in ("RESOLVED", "FALSE_POSITIVE") and not note:
        return False, "Add a note explaining why the alert is being closed."

    now = datetime.now()
    with db.transaction() as cur:
        cur.execute("SELECT status FROM security_alerts WHERE alert_id = %s FOR UPDATE", (int(alert_id),))
        row = cur.fetchone()
        if not row:
            return False, "Alert not found."
        previous = row["status"]
        if previous == new_status and not note:
            return False, "The alert already has that status."
        cur.execute(
            "UPDATE security_alerts SET status = %s, last_updated_by = %s, updated_at = %s WHERE alert_id = %s",
            (new_status, user["user_id"], now, int(alert_id)),
        )
        cur.execute(
            "INSERT INTO alert_investigations (alert_id, user_id, previous_status, new_status, note, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (int(alert_id), user["user_id"], previous, new_status, note or None, now),
        )

    audit.log_action(
        "ALERT_STATUS_CHANGED", user, entity_type="alert", entity_id=alert_id,
        details={"from": previous, "to": new_status}, ip_address=ip_address,
    )
    return True, f"Alert #{alert_id} updated to {new_status.replace('_', ' ')}."


def add_investigation_note(alert_id: int, user: dict, note: str, ip_address: str | None = None) -> tuple[bool, str]:
    note = clean_text(note, MAX_NOTE_LENGTH)
    if not note:
        return False, "The note is empty."
    now = datetime.now()
    with db.transaction() as cur:
        cur.execute("SELECT status FROM security_alerts WHERE alert_id = %s", (int(alert_id),))
        row = cur.fetchone()
        if not row:
            return False, "Alert not found."
        cur.execute(
            "INSERT INTO alert_investigations (alert_id, user_id, previous_status, new_status, note, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (int(alert_id), user["user_id"], row["status"], row["status"], note, now),
        )
        cur.execute(
            "UPDATE security_alerts SET last_updated_by = %s, updated_at = %s WHERE alert_id = %s",
            (user["user_id"], now, int(alert_id)),
        )
    audit.log_action("ALERT_NOTE_ADDED", user, entity_type="alert", entity_id=alert_id, ip_address=ip_address)
    return True, "Note added."


def active_alert_count(include_simulated: bool = True) -> int:
    sql = "SELECT COUNT(*) FROM security_alerts WHERE status IN ('NEW', 'INVESTIGATING')"
    if not include_simulated:
        sql += " AND involves_simulated = 0"
    return int(db.fetch_value(sql, None, 0))


def get_rules() -> pd.DataFrame:
    rows = db.fetch_all(
        "SELECT r.rule_id, r.rule_name, r.description, r.severity, r.threshold, r.window_seconds, "
        "r.secondary_threshold, r.is_enabled, r.updated_at, u.username AS updated_by "
        "FROM detection_rules r LEFT JOIN users u ON u.user_id = r.updated_by ORDER BY r.rule_id"
    )
    return rows_to_df(rows, ["rule_id", "rule_name", "description", "severity", "threshold",
                             "window_seconds", "secondary_threshold", "is_enabled", "updated_at",
                             "updated_by"])


def update_rule(
    rule_id: str,
    threshold: int,
    window_seconds: int,
    severity: str,
    enabled: bool,
    secondary_threshold: int | None,
    actor: dict,
    ip_address: str | None = None,
) -> tuple[bool, str]:
    if severity not in SEVERITIES:
        return False, "Invalid severity."
    if not 1 <= int(threshold) <= 10000:
        return False, "Threshold must be between 1 and 10000."
    if not 10 <= int(window_seconds) <= 86400:
        return False, "Window must be between 10 seconds and 24 hours."
    if secondary_threshold is not None and not 1 <= int(secondary_threshold) <= 1000:
        return False, "Secondary threshold must be between 1 and 1000."
    changed = db.execute(
        "UPDATE detection_rules SET threshold = %s, window_seconds = %s, severity = %s, "
        "is_enabled = %s, secondary_threshold = %s, updated_by = %s WHERE rule_id = %s",
        (int(threshold), int(window_seconds), severity, int(enabled),
         int(secondary_threshold) if secondary_threshold is not None else None,
         actor["user_id"], rule_id),
    )
    if not changed:
        return False, "Rule not found or nothing changed."
    audit.log_action(
        "DETECTION_RULE_UPDATED", actor, entity_type="rule", entity_id=rule_id,
        details={"threshold": threshold, "window_seconds": window_seconds, "severity": severity,
                 "enabled": enabled, "secondary_threshold": secondary_threshold},
        ip_address=ip_address,
    )
    return True, f"Rule {rule_id} updated."
