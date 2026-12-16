"""Audit trail for security-relevant and administrative actions."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

import pandas as pd

from database import connection as db
from utils.helpers import clean_text, rows_to_df

logger = logging.getLogger(__name__)


def log_action(
    action: str,
    user: dict | None = None,
    *,
    username: str | None = None,
    entity_type: str | None = None,
    entity_id: Any = None,
    details: dict | str | None = None,
    ip_address: str | None = None,
) -> None:
    """Write one audit record. A failure to audit is logged but never breaks
    the action that triggered it."""
    if isinstance(details, dict):
        details_text = json.dumps(details, default=str, ensure_ascii=False)
    else:
        details_text = details
    try:
        db.execute(
            "INSERT INTO audit_logs (user_id, username, action, entity_type, entity_id, "
            "details, ip_address, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                user.get("user_id") if user else None,
                clean_text(username or (user or {}).get("username"), 100) or None,
                clean_text(action, 60),
                clean_text(entity_type, 40) or None,
                clean_text(entity_id, 64) if entity_id is not None else None,
                details_text,
                ip_address,
                datetime.now(),
            ),
        )
    except db.DatabaseError:
        logger.exception("Could not write audit record for action %s", action)


def get_audit_logs(
    limit: int = 500,
    action: str | None = None,
    username: str | None = None,
) -> pd.DataFrame:
    conditions, params = [], []
    if action:
        conditions.append("action = %s")
        params.append(action)
    if username:
        conditions.append("username LIKE %s")
        params.append(f"%{username}%")
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    params.append(int(limit))
    rows = db.fetch_all(
        "SELECT audit_id, created_at, username, action, entity_type, entity_id, details, ip_address "
        f"FROM audit_logs {where} ORDER BY created_at DESC, audit_id DESC LIMIT %s",
        params,
    )
    return rows_to_df(rows, ["audit_id", "created_at", "username", "action", "entity_type",
                             "entity_id", "details", "ip_address"])


def get_audit_actions() -> list[str]:
    rows = db.fetch_all("SELECT DISTINCT action FROM audit_logs ORDER BY action")
    return [r["action"] for r in rows]
