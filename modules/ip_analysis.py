"""
Per-IP address analysis.

Sentinel only sees what reaches its own login form: it has no geolocation or
threat-intelligence feed. An IP is labelled from its observed behaviour
("Active alert", "Needs review", "Normal"); a failed login on its own does
not make an address malicious.
"""

from __future__ import annotations

from datetime import date

import pandas as pd

from database import connection as db
from modules.login_monitor import ACTIVITY_COLUMNS, build_filters
from utils.helpers import rows_to_df

IP_SUMMARY_COLUMNS = [
    "ip_address", "total_attempts", "successful", "failed", "distinct_usernames",
    "first_seen", "last_seen", "simulated_events", "total_alerts", "active_alerts",
]

REVIEW_MIN_FAILURES = 5
REVIEW_FAILURE_RATIO = 0.6


def assess_ip(row: dict) -> str:
    """Behaviour-based label for an IP address."""
    if int(row.get("active_alerts") or 0) > 0:
        return "Active alert"
    failed = int(row.get("failed") or 0)
    total = int(row.get("total_attempts") or 0)
    if int(row.get("total_alerts") or 0) > 0:
        return "Previously alerted"
    if failed >= REVIEW_MIN_FAILURES and total and failed / total >= REVIEW_FAILURE_RATIO:
        return "Needs review"
    if int(row.get("distinct_usernames") or 0) >= 4 and failed >= 3:
        return "Needs review"
    return "Normal"


def get_ip_summary(
    start: date | None = None,
    end: date | None = None,
    include_simulated: bool = True,
    ip_search: str | None = None,
) -> pd.DataFrame:
    where, params = build_filters(
        start=start, end=end, include_simulated=include_simulated, ip_address=ip_search, table_alias="l"
    )
    rows = db.fetch_all(
        "SELECT l.ip_address, COUNT(*) AS total_attempts, "
        "COUNT(CASE WHEN l.status = 'SUCCESS' THEN 1 END) AS successful, "
        "COUNT(CASE WHEN l.status = 'FAILED' THEN 1 END) AS failed, "
        "COUNT(DISTINCT l.username) AS distinct_usernames, "
        "MIN(l.event_time) AS first_seen, MAX(l.event_time) AS last_seen, "
        "COUNT(CASE WHEN l.is_simulated = 1 THEN 1 END) AS simulated_events, "
        "COALESCE(MAX(al.total_alerts), 0) AS total_alerts, "
        "COALESCE(MAX(al.active_alerts), 0) AS active_alerts "
        "FROM login_activity l "
        "LEFT JOIN ("
        "  SELECT source_ip, COUNT(*) AS total_alerts, "
        "  COUNT(CASE WHEN status IN ('NEW', 'INVESTIGATING') THEN 1 END) AS active_alerts "
        "  FROM security_alerts WHERE source_ip IS NOT NULL GROUP BY source_ip"
        ") al ON al.source_ip = l.ip_address "
        f"{where} GROUP BY l.ip_address ORDER BY total_attempts DESC",
        params,
    )
    df = rows_to_df(rows, IP_SUMMARY_COLUMNS)
    if df.empty:
        df["assessment"] = pd.Series(dtype=str)
        df["failure_rate"] = pd.Series(dtype=float)
        return df
    df["failure_rate"] = (df["failed"] / df["total_attempts"]).round(3)
    df["assessment"] = [assess_ip(r) for r in df.to_dict("records")]
    return df


def get_ip_activity(ip_address: str, limit: int = 500) -> pd.DataFrame:
    rows = db.fetch_all(
        f"SELECT {', '.join(ACTIVITY_COLUMNS)} FROM login_activity WHERE ip_address = %s "
        "ORDER BY event_time DESC, event_id DESC LIMIT %s",
        (ip_address, int(limit)),
    )
    return rows_to_df(rows, ACTIVITY_COLUMNS)


def get_ip_usernames(ip_address: str) -> pd.DataFrame:
    rows = db.fetch_all(
        "SELECT username, COUNT(*) AS attempts, "
        "COUNT(CASE WHEN status = 'SUCCESS' THEN 1 END) AS successful, "
        "COUNT(CASE WHEN status = 'FAILED' THEN 1 END) AS failed, "
        "MAX(event_time) AS last_attempt "
        "FROM login_activity WHERE ip_address = %s GROUP BY username ORDER BY attempts DESC",
        (ip_address,),
    )
    return rows_to_df(rows, ["username", "attempts", "successful", "failed", "last_attempt"])


def get_ip_alerts(ip_address: str) -> pd.DataFrame:
    """Alerts whose source IP is this address or that include its events."""
    rows = db.fetch_all(
        "SELECT DISTINCT a.alert_id, a.rule_id, a.title, a.severity, a.status, a.detected_at "
        "FROM security_alerts a "
        "LEFT JOIN alert_events ae ON ae.alert_id = a.alert_id "
        "LEFT JOIN login_activity l ON l.event_id = ae.event_id "
        "WHERE a.source_ip = %s OR l.ip_address = %s ORDER BY a.detected_at DESC",
        (ip_address, ip_address),
    )
    return rows_to_df(rows, ["alert_id", "rule_id", "title", "severity", "status", "detected_at"])


def get_ip_hourly(ip_address: str) -> pd.DataFrame:
    rows = db.fetch_all(
        "SELECT DATE_FORMAT(event_time, %s) AS hour, status, COUNT(*) AS attempts "
        "FROM login_activity WHERE ip_address = %s GROUP BY hour, status ORDER BY hour",
        ("%Y-%m-%d %H:00", ip_address),
    )
    return rows_to_df(rows, ["hour", "status", "attempts"])
