"""Small shared helpers: validation, formatting and DataFrame utilities."""

from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from typing import Any, Iterable

import pandas as pd

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,49}$")
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
ALERT_STATUSES = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
RISK_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ROLES = ["ADMIN", "ANALYST"]

STATUS_LABELS = {
    "NEW": "New",
    "INVESTIGATING": "Investigating",
    "RESOLVED": "Resolved",
    "FALSE_POSITIVE": "False Positive",
}


def clean_text(value: Any, max_length: int = 255) -> str:
    """Strip whitespace and control characters and cap the length."""
    if value is None:
        return ""
    text = str(value).strip()
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:max_length]


def is_valid_username(value: str) -> bool:
    return bool(USERNAME_PATTERN.match(value or ""))


def is_valid_email(value: str) -> bool:
    return bool(value) and len(value) <= 255 and bool(EMAIL_PATTERN.match(value))


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def normalize_ip(value: str | None, fallback: str = "127.0.0.1") -> str:
    """Return a valid textual IP address, or the fallback."""
    if not value:
        return fallback
    candidate = value.split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return fallback


def mask_email(email: str) -> str:
    if "@" not in (email or ""):
        return "***"
    local, domain = email.split("@", 1)
    visible = local[:2] if len(local) > 2 else local[:1]
    return f"{visible}***@{domain}"


def day_bounds(start: date | None, end: date | None) -> tuple[datetime | None, datetime | None]:
    """Convert an inclusive date range to [start, end) datetimes."""
    start_dt = datetime.combine(start, time.min) if start else None
    end_dt = datetime.combine(end, time.min) + timedelta(days=1) if end else None
    return start_dt, end_dt


def rows_to_df(rows: list[dict[str, Any]], columns: Iterable[str] | None = None) -> pd.DataFrame:
    """Build a DataFrame from DB rows, converting Decimal values to numbers."""
    df = pd.DataFrame(rows, columns=list(columns) if columns else None)
    for col in df.columns:
        if df[col].dtype == object and df[col].map(lambda v: isinstance(v, Decimal)).any():
            df[col] = pd.to_numeric(df[col])
    return df


def to_csv_bytes(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8-sig")


def format_dt(value: Any) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def humanize_status(status: str) -> str:
    return STATUS_LABELS.get(status, status.title() if status else "-")
