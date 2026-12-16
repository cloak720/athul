"""Aggregated statistics used by the dashboard and the reports page."""

from __future__ import annotations

from datetime import date

import pandas as pd

from database import connection as db
from modules.login_monitor import ACTIVITY_COLUMNS, build_filters
from utils.helpers import day_bounds, rows_to_df


def get_summary_stats(start: date | None = None, end: date | None = None, include_simulated: bool = True) -> dict:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated)
    row = db.fetch_one(
        "SELECT COUNT(*) AS total, "
        "COUNT(CASE WHEN status = 'SUCCESS' THEN 1 END) AS successful, "
        "COUNT(CASE WHEN status = 'FAILED' THEN 1 END) AS failed, "
        "COUNT(DISTINCT ip_address) AS unique_ips, "
        "COUNT(DISTINCT username) AS unique_usernames, "
        "COUNT(CASE WHEN detection_status = 'FLAGGED' THEN 1 END) AS suspicious, "
        "COUNT(CASE WHEN is_simulated = 1 THEN 1 END) AS simulated "
        f"FROM login_activity {where}",
        params,
    ) or {}

    alert_where, alert_params = _alert_filters(start, end, include_simulated)
    alerts = db.fetch_one(
        "SELECT COUNT(*) AS total_alerts, "
        "COUNT(CASE WHEN status IN ('NEW', 'INVESTIGATING') THEN 1 END) AS active_alerts, "
        "COUNT(CASE WHEN status IN ('NEW', 'INVESTIGATING') AND severity IN ('CRITICAL', 'HIGH') THEN 1 END) "
        "AS active_high_alerts "
        f"FROM security_alerts {alert_where}",
        alert_params,
    ) or {}

    stats = {k: int(v or 0) for k, v in {**row, **alerts}.items()}
    total = stats.get("total", 0)
    stats["failure_rate"] = round(stats.get("failed", 0) / total * 100, 1) if total else 0.0
    return stats


def _alert_filters(start: date | None, end: date | None, include_simulated: bool) -> tuple[str, list]:
    conditions, params = [], []
    start_dt, end_dt = day_bounds(start, end)
    if start_dt:
        conditions.append("detected_at >= %s")
        params.append(start_dt)
    if end_dt:
        conditions.append("detected_at < %s")
        params.append(end_dt)
    if not include_simulated:
        conditions.append("involves_simulated = 0")
    return (f"WHERE {' AND '.join(conditions)}" if conditions else ""), params


def get_daily_stats(start: date | None = None, end: date | None = None, include_simulated: bool = True) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated)
    rows = db.fetch_all(
        "SELECT DATE(event_time) AS day, COUNT(*) AS total, "
        "COUNT(CASE WHEN status = 'SUCCESS' THEN 1 END) AS successful, "
        "COUNT(CASE WHEN status = 'FAILED' THEN 1 END) AS failed, "
        "COUNT(CASE WHEN detection_status = 'FLAGGED' THEN 1 END) AS suspicious, "
        "COUNT(DISTINCT ip_address) AS unique_ips "
        f"FROM login_activity {where} GROUP BY DATE(event_time) ORDER BY day",
        params,
    )
    return rows_to_df(rows, ["day", "total", "successful", "failed", "suspicious", "unique_ips"])


def get_hourly_activity(start: date | None = None, end: date | None = None, include_simulated: bool = True) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated)
    rows = db.fetch_all(
        "SELECT DATE_FORMAT(event_time, %s) AS period, status, COUNT(*) AS attempts "
        f"FROM login_activity {where} GROUP BY period, status ORDER BY period",
        ["%Y-%m-%d %H:00", *params],
    )
    df = rows_to_df(rows, ["period", "status", "attempts"])
    if not df.empty:
        df["period"] = pd.to_datetime(df["period"])
    return df


def get_failed_by_ip(start=None, end=None, include_simulated=True, limit: int = 10) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated, status="FAILED")
    rows = db.fetch_all(
        "SELECT ip_address, COUNT(*) AS failed_attempts, COUNT(DISTINCT username) AS usernames_tried "
        f"FROM login_activity {where} GROUP BY ip_address ORDER BY failed_attempts DESC LIMIT %s",
        [*params, int(limit)],
    )
    return rows_to_df(rows, ["ip_address", "failed_attempts", "usernames_tried"])


def get_failed_by_user(start=None, end=None, include_simulated=True, limit: int = 10) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated, status="FAILED")
    rows = db.fetch_all(
        "SELECT username, COUNT(*) AS failed_attempts, COUNT(DISTINCT ip_address) AS source_ips, "
        "MAX(event_time) AS last_failure "
        f"FROM login_activity {where} GROUP BY username ORDER BY failed_attempts DESC LIMIT %s",
        [*params, int(limit)],
    )
    return rows_to_df(rows, ["username", "failed_attempts", "source_ips", "last_failure"])


def get_most_active_ips(start=None, end=None, include_simulated=True, limit: int = 10) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated)
    rows = db.fetch_all(
        "SELECT ip_address, COUNT(*) AS attempts, "
        "COUNT(CASE WHEN status = 'SUCCESS' THEN 1 END) AS successful, "
        "COUNT(CASE WHEN status = 'FAILED' THEN 1 END) AS failed, "
        "COUNT(DISTINCT username) AS usernames "
        f"FROM login_activity {where} GROUP BY ip_address ORDER BY attempts DESC LIMIT %s",
        [*params, int(limit)],
    )
    return rows_to_df(rows, ["ip_address", "attempts", "successful", "failed", "usernames"])


def get_failure_reasons(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated, status="FAILED")
    rows = db.fetch_all(
        f"SELECT event_type, COUNT(*) AS attempts FROM login_activity {where} "
        "GROUP BY event_type ORDER BY attempts DESC",
        params,
    )
    return rows_to_df(rows, ["event_type", "attempts"])


def get_alerts_by_severity(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = _alert_filters(start, end, include_simulated)
    rows = db.fetch_all(
        f"SELECT severity, status, COUNT(*) AS alerts FROM security_alerts {where} "
        "GROUP BY severity, status",
        params,
    )
    return rows_to_df(rows, ["severity", "status", "alerts"])


def get_alerts_by_rule(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = _alert_filters(start, end, include_simulated)
    where = where.replace("detected_at", "a.detected_at").replace("involves_simulated", "a.involves_simulated")
    rows = db.fetch_all(
        "SELECT r.rule_id, r.rule_name, COUNT(a.alert_id) AS alerts, "
        "COUNT(CASE WHEN a.status IN ('NEW', 'INVESTIGATING') THEN 1 END) AS active, "
        "COALESCE(SUM(a.event_count), 0) AS events_involved "
        f"FROM detection_rules r LEFT JOIN security_alerts a ON a.rule_id = r.rule_id "
        f"{where.replace('WHERE', 'AND', 1) if where else ''} "
        "GROUP BY r.rule_id, r.rule_name ORDER BY r.rule_id",
        params,
    )
    return rows_to_df(rows, ["rule_id", "rule_name", "alerts", "active", "events_involved"])


def get_brute_force_alerts(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = _alert_filters(start, end, include_simulated)
    condition = "rule_id = 'BF-001'"
    where = f"{where} AND {condition}" if where else f"WHERE {condition}"
    rows = db.fetch_all(
        "SELECT alert_id, source_ip, affected_usernames, event_count, window_start, window_end, "
        f"status, detected_at FROM security_alerts {where} ORDER BY detected_at DESC",
        params,
    )
    return rows_to_df(rows, ["alert_id", "source_ip", "affected_usernames", "event_count",
                             "window_start", "window_end", "status", "detected_at"])


def export_login_logs(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = build_filters(start=start, end=end, include_simulated=include_simulated)
    rows = db.fetch_all(
        f"SELECT {', '.join(ACTIVITY_COLUMNS)} FROM login_activity {where} ORDER BY event_time, event_id",
        params,
    )
    df = rows_to_df(rows, ACTIVITY_COLUMNS)
    df["is_simulated"] = df["is_simulated"].map({1: "SIMULATED", 0: "LIVE", True: "SIMULATED", False: "LIVE"})
    return df.rename(columns={"is_simulated": "source"})


def export_alerts(start=None, end=None, include_simulated=True) -> pd.DataFrame:
    where, params = _alert_filters(start, end, include_simulated)
    where = where.replace("detected_at", "a.detected_at").replace("involves_simulated", "a.involves_simulated")
    rows = db.fetch_all(
        "SELECT a.alert_id, a.rule_id, r.rule_name, a.title, a.severity, a.status, a.source_ip, "
        "a.affected_usernames, a.event_count, a.window_start, a.window_end, a.detected_at, "
        "u.username AS last_updated_by, a.updated_at, a.involves_simulated, a.description "
        "FROM security_alerts a JOIN detection_rules r ON r.rule_id = a.rule_id "
        f"LEFT JOIN users u ON u.user_id = a.last_updated_by {where} ORDER BY a.detected_at",
        params,
    )
    return rows_to_df(rows, ["alert_id", "rule_id", "rule_name", "title", "severity", "status",
                             "source_ip", "affected_usernames", "event_count", "window_start",
                             "window_end", "detected_at", "last_updated_by", "updated_at",
                             "involves_simulated", "description"])
