"""
Rule-based intrusion detection engine.

The engine is split in two layers:

1. Pure analysis - `analyze_events()` takes a list of `AuthEvent` objects and
   a rule configuration and returns `Finding` objects. It never touches the
   database, which keeps every rule easy to unit test.
2. Persistence - `persist_findings()` turns findings into alerts through an
   `AlertStore`. It prevents duplicate alerts: events that already belong to
   an alert for the same pattern are skipped, and a continuing attack is
   merged into the existing open alert instead of opening a new one.

`run_detection()` wires both layers to MySQL and is called automatically
after new login events are recorded, or manually for a full re-analysis.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Callable, Iterable, Protocol, Sequence

logger = logging.getLogger(__name__)

# Serialises detection runs inside one process so two simultaneous logins
# cannot both open an alert for the same pattern.
_detection_lock = threading.Lock()

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ACTIVE_STATUSES = ("NEW", "INVESTIGATING")

BRUTE_FORCE = "BF-001"
SUSPICIOUS_SUCCESS = "SS-002"
MULTI_ACCOUNT = "MA-003"
HIGH_FREQUENCY = "HF-004"
DISTRIBUTED_FAILURES = "DF-005"


@dataclass(frozen=True)
class RuleConfig:
    rule_id: str
    name: str
    description: str
    severity: str
    threshold: int
    window_seconds: int
    secondary_threshold: int | None = None
    enabled: bool = True

    @property
    def window(self) -> timedelta:
        return timedelta(seconds=self.window_seconds)


DEFAULT_RULES: dict[str, RuleConfig] = {
    BRUTE_FORCE: RuleConfig(
        BRUTE_FORCE,
        "Brute Force Detection",
        "One IP address produces many failed logins in a short window.",
        "HIGH",
        threshold=5,
        window_seconds=120,
    ),
    SUSPICIOUS_SUCCESS: RuleConfig(
        SUSPICIOUS_SUCCESS,
        "Suspicious Successful Login",
        "An account succeeds after a series of failed attempts.",
        "HIGH",
        threshold=3,
        window_seconds=300,
    ),
    MULTI_ACCOUNT: RuleConfig(
        MULTI_ACCOUNT,
        "Multiple Accounts Targeted",
        "One IP address tries many different usernames (enumeration or password spraying).",
        "HIGH",
        threshold=5,
        window_seconds=300,
    ),
    HIGH_FREQUENCY: RuleConfig(
        HIGH_FREQUENCY,
        "Unusual Login Frequency",
        "An account sees an unusually high number of authentication attempts.",
        "MEDIUM",
        threshold=10,
        window_seconds=300,
    ),
    DISTRIBUTED_FAILURES: RuleConfig(
        DISTRIBUTED_FAILURES,
        "Repeated Failures Across Multiple IPs",
        "One account receives failed logins from several different IP addresses.",
        "MEDIUM",
        threshold=5,
        window_seconds=600,
        secondary_threshold=3,
    ),
}


@dataclass(frozen=True)
class AuthEvent:
    event_id: int
    username: str
    ip_address: str
    event_time: datetime
    status: str  # SUCCESS or FAILED
    is_simulated: bool = False

    @property
    def failed(self) -> bool:
        return self.status == "FAILED"


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    dedup_key: str
    source_ip: str | None
    usernames: list[str]
    event_ids: list[int]
    window_start: datetime
    window_end: datetime
    involves_simulated: bool = False

    @property
    def event_count(self) -> int:
        return len(self.event_ids)


@dataclass
class DetectionSummary:
    events_analyzed: int = 0
    findings: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    duplicates_skipped: int = 0
    alert_ids: list[int] = field(default_factory=list)

    def message(self) -> str:
        return (
            f"Analysed {self.events_analyzed} events: {self.alerts_created} new alert(s), "
            f"{self.alerts_updated} updated, {self.duplicates_skipped} duplicate(s) suppressed."
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt_window(seconds: int) -> str:
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{seconds} seconds"


def _fmt_time(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _unique(values: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        seen.setdefault(value, None)
    return list(seen)


def _group_by(events: Iterable[AuthEvent], key: Callable[[AuthEvent], str]) -> dict[str, list[AuthEvent]]:
    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    for group in groups.values():
        group.sort(key=lambda e: (e.event_time, e.event_id))
    return groups


def find_bursts(
    events: Sequence[AuthEvent],
    window: timedelta,
    qualifies: Callable[[Sequence[AuthEvent]], bool],
) -> list[list[AuthEvent]]:
    """Slide a time window over time-ordered events and return the bursts in
    which `qualifies(window_events)` is true. Overlapping qualifying windows
    are merged so one continuous attack becomes one burst."""
    bursts: list[tuple[int, int]] = []
    start = 0
    for end in range(len(events)):
        while events[end].event_time - events[start].event_time > window:
            start += 1
        if not qualifies(events[start:end + 1]):
            continue
        if bursts and start <= bursts[-1][1]:
            bursts[-1] = (bursts[-1][0], end)
        else:
            bursts.append((start, end))
    return [list(events[s:e + 1]) for s, e in bursts]


def _finding_base(rule: RuleConfig, burst: Sequence[AuthEvent]) -> dict:
    return {
        "rule_id": rule.rule_id,
        "severity": rule.severity,
        "event_ids": [e.event_id for e in burst],
        "window_start": burst[0].event_time,
        "window_end": burst[-1].event_time,
        "involves_simulated": any(e.is_simulated for e in burst),
    }


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

def detect_brute_force(events: Sequence[AuthEvent], rule: RuleConfig) -> list[Finding]:
    """Rule BF-001: >= threshold failed logins from one IP inside the window."""
    findings = []
    failed = [e for e in events if e.failed]
    for ip, group in _group_by(failed, lambda e: e.ip_address).items():
        for burst in find_bursts(group, rule.window, lambda w: len(w) >= rule.threshold):
            users = _unique(e.username for e in burst)
            findings.append(Finding(
                **_finding_base(rule, burst),
                title=f"Potential brute-force attack from {ip}",
                description=(
                    f"{len(burst)} failed login attempts from {ip} between "
                    f"{_fmt_time(burst[0].event_time)} and {_fmt_time(burst[-1].event_time)} "
                    f"(rule: {rule.threshold} or more failures within "
                    f"{_fmt_window(rule.window_seconds)}). Targeted account(s): {', '.join(users)}."
                ),
                dedup_key=f"{rule.rule_id}|ip={ip}",
                source_ip=ip,
                usernames=users,
            ))
    return findings


def detect_suspicious_success(events: Sequence[AuthEvent], rule: RuleConfig) -> list[Finding]:
    """Rule SS-002: an account logs in successfully after >= threshold failed
    attempts in the preceding window. Failures before an earlier success are
    not counted again."""
    findings = []
    for username, group in _group_by(events, lambda e: e.username).items():
        last_success_time: datetime | None = None
        for index, event in enumerate(group):
            if event.failed:
                continue
            earliest = event.event_time - rule.window
            failures = [
                e for e in group[:index]
                if e.failed
                and e.event_time >= earliest
                and (last_success_time is None or e.event_time > last_success_time)
            ]
            last_success_time = event.event_time
            if len(failures) < rule.threshold:
                continue
            burst = failures + [event]
            failure_ips = _unique(e.ip_address for e in failures)
            findings.append(Finding(
                **_finding_base(rule, burst),
                title=f"Successful login after {len(failures)} failed attempts on '{username}'",
                description=(
                    f"Account '{username}' logged in successfully from {event.ip_address} at "
                    f"{_fmt_time(event.event_time)} after {len(failures)} failed attempts in the "
                    f"previous {_fmt_window(rule.window_seconds)}. Failed attempts came from: "
                    f"{', '.join(failure_ips)}. The credentials may have been guessed."
                ),
                dedup_key=f"{rule.rule_id}|user={username}|success={event.event_id}",
                source_ip=event.ip_address,
                usernames=[username],
            ))
    return findings


def detect_multi_account(events: Sequence[AuthEvent], rule: RuleConfig) -> list[Finding]:
    """Rule MA-003: one IP tries >= threshold distinct usernames in the window."""
    findings = []
    for ip, group in _group_by(events, lambda e: e.ip_address).items():
        qualifies = lambda w: len({e.username for e in w}) >= rule.threshold  # noqa: E731
        for burst in find_bursts(group, rule.window, qualifies):
            users = _unique(e.username for e in burst)
            failed = sum(1 for e in burst if e.failed)
            findings.append(Finding(
                **_finding_base(rule, burst),
                title=f"{len(users)} accounts targeted from {ip}",
                description=(
                    f"{ip} attempted to authenticate as {len(users)} different usernames "
                    f"({len(burst)} attempts, {failed} failed) between "
                    f"{_fmt_time(burst[0].event_time)} and {_fmt_time(burst[-1].event_time)}. "
                    "This matches a username enumeration or password-spraying pattern. "
                    f"Usernames: {', '.join(users)}."
                ),
                dedup_key=f"{rule.rule_id}|ip={ip}",
                source_ip=ip,
                usernames=users,
            ))
    return findings


def detect_high_frequency(events: Sequence[AuthEvent], rule: RuleConfig) -> list[Finding]:
    """Rule HF-004: an account sees >= threshold attempts in the window."""
    findings = []
    for username, group in _group_by(events, lambda e: e.username).items():
        for burst in find_bursts(group, rule.window, lambda w: len(w) >= rule.threshold):
            ips = _unique(e.ip_address for e in burst)
            failed = sum(1 for e in burst if e.failed)
            findings.append(Finding(
                **_finding_base(rule, burst),
                title=f"Unusual login frequency for '{username}'",
                description=(
                    f"Account '{username}' had {len(burst)} authentication attempts "
                    f"({failed} failed) between {_fmt_time(burst[0].event_time)} and "
                    f"{_fmt_time(burst[-1].event_time)}, above the limit of {rule.threshold} "
                    f"per {_fmt_window(rule.window_seconds)}. Source IPs: {', '.join(ips)}."
                ),
                dedup_key=f"{rule.rule_id}|user={username}",
                source_ip=ips[0] if len(ips) == 1 else None,
                usernames=[username],
            ))
    return findings


def detect_distributed_failures(events: Sequence[AuthEvent], rule: RuleConfig) -> list[Finding]:
    """Rule DF-005: one account gets >= threshold failures from at least
    `secondary_threshold` distinct IPs in the window."""
    min_ips = rule.secondary_threshold or 3
    findings = []
    failed = [e for e in events if e.failed]
    for username, group in _group_by(failed, lambda e: e.username).items():
        qualifies = lambda w: len(w) >= rule.threshold and len({e.ip_address for e in w}) >= min_ips  # noqa: E731
        for burst in find_bursts(group, rule.window, qualifies):
            ips = _unique(e.ip_address for e in burst)
            findings.append(Finding(
                **_finding_base(rule, burst),
                title=f"Failed logins on '{username}' from {len(ips)} IP addresses",
                description=(
                    f"Account '{username}' received {len(burst)} failed login attempts from "
                    f"{len(ips)} different IP addresses between {_fmt_time(burst[0].event_time)} "
                    f"and {_fmt_time(burst[-1].event_time)}. This can indicate a distributed "
                    f"attack against one account. IPs: {', '.join(ips)}."
                ),
                dedup_key=f"{rule.rule_id}|user={username}",
                source_ip=None,
                usernames=[username],
            ))
    return findings


RULE_FUNCTIONS: dict[str, Callable[[Sequence[AuthEvent], RuleConfig], list[Finding]]] = {
    BRUTE_FORCE: detect_brute_force,
    SUSPICIOUS_SUCCESS: detect_suspicious_success,
    MULTI_ACCOUNT: detect_multi_account,
    HIGH_FREQUENCY: detect_high_frequency,
    DISTRIBUTED_FAILURES: detect_distributed_failures,
}


def analyze_events(
    events: Sequence[AuthEvent],
    rules: dict[str, RuleConfig] | None = None,
) -> list[Finding]:
    """Run every enabled rule over the events and return all findings."""
    rules = rules or DEFAULT_RULES
    ordered = sorted(events, key=lambda e: (e.event_time, e.event_id))
    findings: list[Finding] = []
    for rule_id, func in RULE_FUNCTIONS.items():
        rule = rules.get(rule_id)
        if rule is None or not rule.enabled:
            continue
        findings.extend(func(ordered, rule))
    return findings


# ---------------------------------------------------------------------------
# Persistence with duplicate prevention
# ---------------------------------------------------------------------------

class AlertStore(Protocol):
    def alerted_event_ids(self, dedup_key: str) -> set[int]: ...

    def find_open_alert(self, dedup_key: str, not_before: datetime) -> dict | None: ...

    def create_alert(self, finding: Finding) -> int: ...

    def merge_into_alert(self, alert: dict, finding: Finding, new_event_ids: list[int]) -> None: ...

    def flag_events(self, event_ids: list[int], severity: str) -> None: ...


def persist_findings(
    findings: Iterable[Finding],
    store: AlertStore,
    rules: dict[str, RuleConfig] | None = None,
    summary: DetectionSummary | None = None,
) -> DetectionSummary:
    rules = rules or DEFAULT_RULES
    summary = summary or DetectionSummary()
    for finding in findings:
        summary.findings += 1
        already = store.alerted_event_ids(finding.dedup_key)
        new_ids = [eid for eid in finding.event_ids if eid not in already]
        if not new_ids:
            summary.duplicates_skipped += 1
            continue

        rule = rules.get(finding.rule_id)
        gap = rule.window if rule else timedelta(minutes=5)
        open_alert = store.find_open_alert(finding.dedup_key, finding.window_start - gap)
        if open_alert:
            store.merge_into_alert(open_alert, finding, new_ids)
            summary.alerts_updated += 1
            summary.alert_ids.append(int(open_alert["alert_id"]))
        else:
            # Either a brand new pattern, or new activity after an earlier
            # alert for the same pattern was closed: only the new events go in.
            if len(new_ids) != len(finding.event_ids):
                finding = replace(finding, event_ids=new_ids)
            alert_id = store.create_alert(finding)
            summary.alerts_created += 1
            summary.alert_ids.append(alert_id)
        store.flag_events(new_ids, finding.severity)
    return summary


class MySQLAlertStore:
    """AlertStore backed by the security_alerts / alert_events tables."""

    def __init__(self, db_module=None):
        if db_module is None:
            from database import connection as db_module
        self.db = db_module

    def alerted_event_ids(self, dedup_key: str) -> set[int]:
        rows = self.db.fetch_all(
            "SELECT ae.event_id FROM alert_events ae "
            "JOIN security_alerts a ON a.alert_id = ae.alert_id "
            "WHERE a.dedup_key = %s",
            (dedup_key,),
        )
        return {int(r["event_id"]) for r in rows}

    def find_open_alert(self, dedup_key: str, not_before: datetime) -> dict | None:
        return self.db.fetch_one(
            "SELECT alert_id, event_count, window_start, window_end, affected_usernames "
            "FROM security_alerts WHERE dedup_key = %s AND status IN (%s, %s) "
            "AND window_end >= %s ORDER BY window_end DESC LIMIT 1",
            (dedup_key, *ACTIVE_STATUSES, not_before),
        )

    def create_alert(self, finding: Finding) -> int:
        with self.db.transaction() as cur:
            cur.execute(
                "INSERT INTO security_alerts (rule_id, title, severity, status, source_ip, "
                "affected_usernames, description, event_count, window_start, window_end, "
                "dedup_key, involves_simulated, detected_at) "
                "VALUES (%s, %s, %s, 'NEW', %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    finding.rule_id, finding.title[:200], finding.severity, finding.source_ip,
                    ", ".join(finding.usernames)[:1000], finding.description,
                    finding.event_count, finding.window_start, finding.window_end,
                    finding.dedup_key[:255], int(finding.involves_simulated), datetime.now(),
                ),
            )
            alert_id = cur.lastrowid
            cur.executemany(
                "INSERT IGNORE INTO alert_events (alert_id, event_id) VALUES (%s, %s)",
                [(alert_id, eid) for eid in finding.event_ids],
            )
        return int(alert_id)

    def merge_into_alert(self, alert: dict, finding: Finding, new_event_ids: list[int]) -> None:
        alert_id = int(alert["alert_id"])
        existing_users = [u.strip() for u in (alert.get("affected_usernames") or "").split(",") if u.strip()]
        users = _unique(existing_users + finding.usernames)
        with self.db.transaction() as cur:
            cur.executemany(
                "INSERT IGNORE INTO alert_events (alert_id, event_id) VALUES (%s, %s)",
                [(alert_id, eid) for eid in new_event_ids],
            )
            cur.execute("SELECT COUNT(*) AS n FROM alert_events WHERE alert_id = %s", (alert_id,))
            total = int(cur.fetchone()["n"])
            cur.execute(
                "UPDATE security_alerts SET title = %s, description = %s, event_count = %s, "
                "affected_usernames = %s, window_start = LEAST(window_start, %s), "
                "window_end = GREATEST(window_end, %s), "
                "involves_simulated = GREATEST(involves_simulated, %s) WHERE alert_id = %s",
                (
                    finding.title[:200], finding.description, total, ", ".join(users)[:1000],
                    finding.window_start, finding.window_end, int(finding.involves_simulated),
                    alert_id,
                ),
            )

    def flag_events(self, event_ids: list[int], severity: str) -> None:
        if not event_ids:
            return
        level = SEVERITY_ORDER.index(severity) + 1
        for chunk_start in range(0, len(event_ids), 500):
            chunk = event_ids[chunk_start:chunk_start + 500]
            self.db.execute(
                "UPDATE login_activity SET detection_status = 'FLAGGED', "
                "risk_level = CASE WHEN FIELD(risk_level, 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL') < %s "
                "THEN %s ELSE risk_level END "
                f"WHERE event_id IN ({self.db.placeholders(len(chunk))})",
                (level, severity, *chunk),
            )


# ---------------------------------------------------------------------------
# Database-driven entry points
# ---------------------------------------------------------------------------

def load_rules(db_module=None) -> dict[str, RuleConfig]:
    """Read rule configuration from MySQL, falling back to the defaults."""
    if db_module is None:
        from database import connection as db_module
    rules = dict(DEFAULT_RULES)
    rows = db_module.fetch_all(
        "SELECT rule_id, rule_name, description, severity, threshold, window_seconds, "
        "secondary_threshold, is_enabled FROM detection_rules"
    )
    for row in rows:
        rules[row["rule_id"]] = RuleConfig(
            rule_id=row["rule_id"],
            name=row["rule_name"],
            description=row["description"],
            severity=row["severity"],
            threshold=int(row["threshold"]),
            window_seconds=int(row["window_seconds"]),
            secondary_threshold=(
                int(row["secondary_threshold"]) if row["secondary_threshold"] is not None else None
            ),
            enabled=bool(row["is_enabled"]),
        )
    return rules


def load_events(start: datetime | None = None, end: datetime | None = None, db_module=None) -> list[AuthEvent]:
    if db_module is None:
        from database import connection as db_module
    conditions, params = [], []
    if start is not None:
        conditions.append("event_time >= %s")
        params.append(start)
    if end is not None:
        conditions.append("event_time <= %s")
        params.append(end)
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    rows = db_module.fetch_all(
        "SELECT event_id, username, ip_address, event_time, status, is_simulated "
        f"FROM login_activity {where} ORDER BY event_time, event_id",
        params,
    )
    return [
        AuthEvent(
            event_id=int(r["event_id"]),
            username=r["username"],
            ip_address=r["ip_address"],
            event_time=r["event_time"],
            status=r["status"],
            is_simulated=bool(r["is_simulated"]),
        )
        for r in rows
    ]


def run_detection(
    since: datetime | None = None,
    until: datetime | None = None,
    full: bool = False,
    db_module=None,
) -> DetectionSummary:
    """Analyse stored login activity and persist alerts.

    - full=True re-analyses every stored event (manual re-analysis).
    - otherwise the events from `since` (default: the configured lookback
      before now) are analysed. The start is padded by the longest rule
      window so bursts that began earlier are still seen in full.
    """
    from config import get_settings

    if db_module is None:
        from database import connection as db_module

    with _detection_lock:
        return _run_detection_locked(since, until, full, db_module, get_settings().detection_lookback_minutes)


def _run_detection_locked(since, until, full, db_module, lookback_minutes) -> DetectionSummary:
    rules = load_rules(db_module)
    longest = max((r.window for r in rules.values()), default=timedelta(minutes=10))
    if full:
        start = None
    else:
        base = since or (datetime.now() - timedelta(minutes=lookback_minutes))
        start = base - longest
    events = load_events(start, until, db_module)

    summary = DetectionSummary(events_analyzed=len(events))
    if events:
        findings = analyze_events(events, rules)
        persist_findings(findings, MySQLAlertStore(db_module), rules, summary)
        # Everything analysed that was not flagged is now known to be clean.
        pending = [e.event_id for e in events]
        for chunk_start in range(0, len(pending), 1000):
            chunk = pending[chunk_start:chunk_start + 1000]
            db_module.execute(
                "UPDATE login_activity SET detection_status = 'CLEAN' "
                f"WHERE detection_status = 'PENDING' AND event_id IN ({db_module.placeholders(len(chunk))})",
                chunk,
            )
    logger.info(summary.message())
    return summary
