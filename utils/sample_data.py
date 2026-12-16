"""
Demonstration and simulation data.

Everything created here is stored with is_simulated = 1 and shown as
"Simulated" in the interface, so it can never be mistaken for activity that
reached the real sign-in form. Attacker addresses use the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which
are reserved for examples and never belong to real hosts.

Each attack scenario is shaped to trigger exactly one detection rule, so the
demo shows every rule firing once while normal activity stays clean.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from typing import Callable

from database import connection as db
from modules import audit, detection_engine, login_monitor
from modules.login_monitor import LoginEvent

NORMAL_USERS = {
    "asharma": ["10.10.1.21", "192.168.1.21"],
    "rkumar": ["10.10.1.34"],
    "pnair": ["10.10.2.15", "192.168.1.15"],
    "jthomas": ["10.10.2.47"],
    "mjoseph": ["10.10.3.12"],
    "svarghese": ["10.10.3.58", "192.168.1.58"],
    "akhan": ["10.10.4.9"],
    "dmenon": ["10.10.4.23"],
    "finance01": ["10.10.5.30"],
    "lmathew": ["10.10.5.41"],
}

SPRAY_USERNAMES = ["admin", "administrator", "test", "guest", "support", "backup", "oracle"]

BROWSER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/131.0",
]
SCRIPT_AGENTS = ["python-requests/2.32.3", "curl/8.10.1", "Go-http-client/1.1"]

SCENARIOS = {
    "BRUTE_FORCE": "Brute-force attack (many failures from one IP)",
    "SUCCESS_AFTER_FAILURES": "Successful login after repeated failures",
    "MULTI_ACCOUNT": "One IP targeting many usernames (password spraying)",
    "DISTRIBUTED": "Many IPs targeting one account",
    "HIGH_FREQUENCY": "Unusual login frequency on one account",
}

# Which rule each scenario is designed to trigger.
SCENARIO_RULES = {
    "BRUTE_FORCE": detection_engine.BRUTE_FORCE,
    "SUCCESS_AFTER_FAILURES": detection_engine.SUSPICIOUS_SUCCESS,
    "MULTI_ACCOUNT": detection_engine.MULTI_ACCOUNT,
    "DISTRIBUTED": detection_engine.DISTRIBUTED_FAILURES,
    "HIGH_FREQUENCY": detection_engine.HIGH_FREQUENCY,
}


def _event(username, ip, event_type, when, agent) -> LoginEvent:
    return LoginEvent(
        username=username, ip_address=ip, event_type=event_type,
        event_time=when, user_agent=agent, is_simulated=True,
    )


def _doc_ip(rng: random.Random) -> str:
    prefix = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return f"{prefix}.{rng.randint(2, 254)}"


# ---------------------------------------------------------------------------
# Scenario builders: each returns events starting at `start`.
# ---------------------------------------------------------------------------

def scenario_brute_force(start: datetime, rng: random.Random, ip: str | None = None,
                         usernames: list[str] | None = None) -> list[LoginEvent]:
    """9 failures from one IP in ~2 minutes against two accounts -> BF-001."""
    ip = ip or "203.0.113.45"
    usernames = usernames or ["admin", "root"]
    agent = rng.choice(SCRIPT_AGENTS)
    events, when = [], start
    for i in range(9):
        user = usernames[i % len(usernames)]
        event_type = "INVALID_PASSWORD" if user in NORMAL_USERS or user == "admin" else "INVALID_USERNAME"
        events.append(_event(user, ip, event_type, when, agent))
        when += timedelta(seconds=rng.randint(8, 13))
    return events


def scenario_success_after_failures(start: datetime, rng: random.Random, ip: str | None = None,
                                    username: str = "pnair") -> list[LoginEvent]:
    """4 failures then a success on one account within ~3 minutes -> SS-002."""
    ip = ip or "198.51.100.23"
    agent = rng.choice(BROWSER_AGENTS)
    events, when = [], start
    for _ in range(4):
        events.append(_event(username, ip, "INVALID_PASSWORD", when, agent))
        when += timedelta(seconds=rng.randint(35, 45))
    events.append(_event(username, ip, "LOGIN_SUCCESS", when + timedelta(seconds=20), agent))
    return events


def scenario_multi_account(start: datetime, rng: random.Random, ip: str | None = None) -> list[LoginEvent]:
    """7 different usernames from one IP, one attempt every 40 s -> MA-003.
    The spacing keeps any 2-minute window below the brute-force threshold."""
    ip = ip or "192.0.2.77"
    agent = rng.choice(SCRIPT_AGENTS)
    events = []
    for i, user in enumerate(SPRAY_USERNAMES):
        event_type = "INVALID_PASSWORD" if user == "admin" else "INVALID_USERNAME"
        events.append(_event(user, ip, event_type, start + timedelta(seconds=40 * i), agent))
    return events


def scenario_distributed(start: datetime, rng: random.Random, username: str = "finance01",
                         ips: list[str] | None = None) -> list[LoginEvent]:
    """6 failures on one account from 4 IPs over ~8 minutes -> DF-005."""
    ips = ips or ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]
    events = []
    for i in range(6):
        when = start + timedelta(seconds=85 * i)
        events.append(_event(username, ips[i % len(ips)], "INVALID_PASSWORD", when, rng.choice(SCRIPT_AGENTS)))
    return events


def scenario_high_frequency(start: datetime, rng: random.Random, username: str = "svc.reporting",
                            ip: str = "10.20.30.40") -> list[LoginEvent]:
    """12 attempts on one account in 4 minutes, mostly successful -> HF-004."""
    agent = "python-requests/2.32.3"
    events = []
    failures_at = {3, 8}
    for i in range(12):
        event_type = "INVALID_PASSWORD" if i in failures_at else "LOGIN_SUCCESS"
        events.append(_event(username, ip, event_type, start + timedelta(seconds=20 * i), agent))
    return events


SCENARIO_BUILDERS: dict[str, Callable[..., list[LoginEvent]]] = {
    "BRUTE_FORCE": scenario_brute_force,
    "SUCCESS_AFTER_FAILURES": scenario_success_after_failures,
    "MULTI_ACCOUNT": scenario_multi_account,
    "DISTRIBUTED": scenario_distributed,
    "HIGH_FREQUENCY": scenario_high_frequency,
}


# ---------------------------------------------------------------------------
# Full demonstration dataset
# ---------------------------------------------------------------------------

def _normal_activity(now: datetime, days: int, rng: random.Random) -> list[LoginEvent]:
    """Office-hours sign-ins for regular users, with the odd single typo.
    Attack scenarios are placed at night, so they never mix with this."""
    events: list[LoginEvent] = []
    today = now.date()
    for day_offset in range(days, -1, -1):
        day = today - timedelta(days=day_offset)
        for username, ips in NORMAL_USERS.items():
            agent = BROWSER_AGENTS[sum(map(ord, username)) % len(BROWSER_AGENTS)]
            for _ in range(rng.randint(1, 3)):
                minute_of_day = rng.randint(8 * 60, 19 * 60)
                when = datetime.combine(day, time()) + timedelta(minutes=minute_of_day, seconds=rng.randint(0, 59))
                if when >= now:
                    continue
                ip = rng.choice(ips)
                if rng.random() < 0.12:
                    events.append(_event(username, ip, "INVALID_PASSWORD",
                                         when - timedelta(seconds=rng.randint(20, 90)), agent))
                events.append(_event(username, ip, "LOGIN_SUCCESS", when, agent))
        # occasional mistyped username
        if rng.random() < 0.4:
            user = rng.choice(list(NORMAL_USERS))
            when = datetime.combine(day, time(rng.randint(9, 17), rng.randint(0, 59)))
            if when < now:
                events.append(_event(user + rng.choice(["1", "x", "_"]), rng.choice(NORMAL_USERS[user]),
                                     "INVALID_USERNAME", when, BROWSER_AGENTS[0]))
    return events


def generate_demo_dataset(now: datetime | None = None, seed: int | None = None, days: int = 7) -> list[LoginEvent]:
    """Build a week of realistic activity plus one instance of every attack
    scenario. Pure function: nothing is written to the database."""
    now = (now or datetime.now()).replace(microsecond=0)
    rng = random.Random(seed)
    today = datetime.combine(now.date(), time())

    events = _normal_activity(now, days, rng)

    def at(days_back: int, hour: int, minute: int) -> datetime:
        return today - timedelta(days=days_back) + timedelta(hours=hour, minutes=minute)

    # A couple of typos followed by a success: normal, must NOT raise an alert.
    events += [
        _event("jthomas", "10.10.2.47", "INVALID_PASSWORD", at(6, 21, 30), BROWSER_AGENTS[1]),
        _event("jthomas", "10.10.2.47", "INVALID_PASSWORD", at(6, 21, 31), BROWSER_AGENTS[1]),
        _event("jthomas", "10.10.2.47", "LOGIN_SUCCESS", at(6, 21, 32), BROWSER_AGENTS[1]),
    ]
    # A disabled former employee still trying to sign in.
    events.append(_event("former.employee", "10.10.9.14", "ACCOUNT_DISABLED", at(2, 20, 15), BROWSER_AGENTS[0]))

    # Attack scenarios run at night, away from office-hours activity.
    events += scenario_brute_force(at(1, 2, 14), rng)
    events += scenario_success_after_failures(at(2, 3, 5), rng)
    events += scenario_multi_account(at(3, 1, 40), rng)
    events += scenario_distributed(at(4, 3, 30), rng)
    events += scenario_high_frequency(at(5, 4, 10), rng)

    return sorted(events, key=lambda e: e.event_time)


def to_auth_events(events: list[LoginEvent]) -> list[detection_engine.AuthEvent]:
    """Convert LoginEvents to engine events with synthetic ids (for tests)."""
    return [
        detection_engine.AuthEvent(i + 1, e.username, e.ip_address, e.event_time, e.status, True)
        for i, e in enumerate(sorted(events, key=lambda e: e.event_time))
    ]


@dataclass
class SimulationResult:
    events_created: int
    summary: detection_engine.DetectionSummary

    def message(self) -> str:
        return f"{self.events_created} simulated event(s) recorded. {self.summary.message()}"


def _store(events: list[LoginEvent], actor: dict, action: str, details: dict, ip: str | None,
           full_analysis: bool = False) -> SimulationResult:
    login_monitor.record_events(events, run_detection=False)
    if full_analysis:
        summary = detection_engine.run_detection(full=True)
    else:
        summary = detection_engine.run_detection(since=min(e.event_time for e in events))
    audit.log_action(action, actor, entity_type="simulation",
                     details={**details, "events": len(events)}, ip_address=ip)
    return SimulationResult(len(events), summary)


def load_demo_data(actor: dict, ip: str | None = None, seed: int | None = None) -> SimulationResult:
    events = generate_demo_dataset(seed=seed)
    return _store(events, actor, "DEMO_DATA_GENERATED", {"scenarios": list(SCENARIOS)}, ip, full_analysis=True)


def clear_simulated_data(actor: dict, ip: str | None = None) -> tuple[int, int]:
    """Delete simulated events and any alert that involved them. Users and
    detection rule settings are never touched. Real activity is re-analysed
    afterwards so alerts based only on real events are rebuilt."""
    with db.transaction() as cur:
        cur.execute("DELETE FROM security_alerts WHERE involves_simulated = 1")
        alerts_removed = cur.rowcount
        cur.execute("DELETE FROM login_activity WHERE is_simulated = 1")
        events_removed = cur.rowcount
    detection_engine.run_detection(full=True)
    audit.log_action("DEMO_DATA_CLEARED", actor, entity_type="simulation",
                     details={"events_removed": events_removed, "alerts_removed": alerts_removed},
                     ip_address=ip)
    return events_removed, alerts_removed


# ---------------------------------------------------------------------------
# Targeted simulations for the Login Activity page
# ---------------------------------------------------------------------------

def _pick_user(rng: random.Random, username: str | None) -> str:
    return username or rng.choice(list(NORMAL_USERS))


def simulate_successful_logins(count: int, actor: dict, username: str | None = None,
                               ip_address: str | None = None, ip: str | None = None) -> SimulationResult:
    rng = random.Random()
    now = datetime.now()
    events = []
    for _ in range(count):
        user = _pick_user(rng, username)
        source = ip_address or rng.choice(NORMAL_USERS.get(user, ["10.10.8.8"]))
        when = now - timedelta(minutes=rng.randint(1, 120), seconds=rng.randint(0, 59))
        events.append(_event(user, source, "LOGIN_SUCCESS", when, rng.choice(BROWSER_AGENTS)))
    return _store(events, actor, "SIMULATED_SUCCESSFUL_LOGINS",
                  {"username": username, "ip": ip_address}, ip)


def simulate_failed_logins(count: int, actor: dict, username: str | None = None,
                           ip_address: str | None = None, failure_type: str = "INVALID_PASSWORD",
                           ip: str | None = None) -> SimulationResult:
    rng = random.Random()
    now = datetime.now()
    events = []
    for _ in range(count):
        user = _pick_user(rng, username)
        source = ip_address or rng.choice(NORMAL_USERS.get(user, ["10.10.8.8"]))
        when = now - timedelta(minutes=rng.randint(1, 120), seconds=rng.randint(0, 59))
        events.append(_event(user, source, failure_type, when, rng.choice(BROWSER_AGENTS)))
    return _store(events, actor, "SIMULATED_FAILED_LOGINS",
                  {"username": username, "ip": ip_address, "failure_type": failure_type}, ip)


def simulate_repeated_failures(username: str, ip_address: str, attempts: int, interval_seconds: int,
                               actor: dict, failure_type: str = "INVALID_PASSWORD",
                               end_with_success: bool = False, ip: str | None = None) -> SimulationResult:
    """Consecutive failures ending now, optionally followed by a success."""
    now = datetime.now().replace(microsecond=0)
    total = attempts + (1 if end_with_success else 0)
    start = now - timedelta(seconds=interval_seconds * (total - 1))
    events = [
        _event(username, ip_address, failure_type, start + timedelta(seconds=interval_seconds * i),
               SCRIPT_AGENTS[0])
        for i in range(attempts)
    ]
    if end_with_success:
        events.append(_event(username, ip_address, "LOGIN_SUCCESS", now, BROWSER_AGENTS[0]))
    return _store(events, actor, "SIMULATED_REPEATED_FAILURES",
                  {"username": username, "ip": ip_address, "attempts": attempts,
                   "interval_seconds": interval_seconds, "end_with_success": end_with_success}, ip)


def simulate_scenario(name: str, actor: dict, ip: str | None = None) -> SimulationResult:
    """Run one attack scenario ending just now, with fresh attacker IPs so
    each run is a separate incident."""
    if name not in SCENARIO_BUILDERS:
        raise ValueError(f"Unknown scenario: {name}")
    rng = random.Random()
    start = datetime.now().replace(microsecond=0) - timedelta(minutes=9)
    if name == "BRUTE_FORCE":
        events = scenario_brute_force(start, rng, ip=_doc_ip(rng))
    elif name == "SUCCESS_AFTER_FAILURES":
        events = scenario_success_after_failures(start, rng, ip=_doc_ip(rng),
                                                 username=rng.choice(list(NORMAL_USERS)))
    elif name == "MULTI_ACCOUNT":
        events = scenario_multi_account(start, rng, ip=_doc_ip(rng))
    elif name == "DISTRIBUTED":
        events = scenario_distributed(start, rng, username=rng.choice(list(NORMAL_USERS)),
                                      ips=[_doc_ip(rng) for _ in range(4)])
    else:
        events = scenario_high_frequency(start, rng, username=f"svc.batch{rng.randint(1, 99):02d}",
                                         ip=f"10.20.{rng.randint(1, 254)}.{rng.randint(1, 254)}")
    return _store(events, actor, "SIMULATED_SCENARIO", {"scenario": name}, ip)
