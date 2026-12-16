from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta

import pytest

from modules import detection_engine as de
from utils import sample_data

T0 = datetime(2026, 3, 10, 2, 0, 0)


def ev(event_id, seconds, username="alice", ip="203.0.113.5", status="FAILED"):
    return de.AuthEvent(event_id, username, ip, T0 + timedelta(seconds=seconds), status)


def failures(count, spacing, start_id=1, **kwargs):
    return [ev(start_id + i, i * spacing, **kwargs) for i in range(count)]


def rules_with(rule_id, **changes):
    rules = dict(de.DEFAULT_RULES)
    rules[rule_id] = replace(rules[rule_id], **changes)
    return rules


def rule_ids(findings):
    return sorted(f.rule_id for f in findings)


# --- Rule BF-001: brute force -------------------------------------------------

def test_brute_force_detected_at_threshold():
    findings = de.detect_brute_force(failures(5, 20), de.DEFAULT_RULES[de.BRUTE_FORCE])
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "HIGH"
    assert f.source_ip == "203.0.113.5"
    assert f.event_count == 5
    assert f.usernames == ["alice"]


def test_brute_force_below_threshold():
    assert de.detect_brute_force(failures(4, 10), de.DEFAULT_RULES[de.BRUTE_FORCE]) == []


def test_brute_force_outside_window():
    # 5 failures, 45 s apart: any 2-minute window holds at most 3 of them.
    assert de.detect_brute_force(failures(5, 45), de.DEFAULT_RULES[de.BRUTE_FORCE]) == []


def test_brute_force_ignores_successes():
    events = failures(4, 10) + [ev(99, 45, status="SUCCESS")]
    assert de.detect_brute_force(events, de.DEFAULT_RULES[de.BRUTE_FORCE]) == []


def test_brute_force_records_all_targeted_users():
    events = [ev(i, i * 10, username=["alice", "bob"][i % 2]) for i in range(6)]
    f = de.detect_brute_force(events, de.DEFAULT_RULES[de.BRUTE_FORCE])[0]
    assert set(f.usernames) == {"alice", "bob"}


def test_continuous_attack_is_one_finding():
    findings = de.detect_brute_force(failures(30, 10), de.DEFAULT_RULES[de.BRUTE_FORCE])
    assert len(findings) == 1 and findings[0].event_count == 30


def test_threshold_is_configurable():
    rules = rules_with(de.BRUTE_FORCE, threshold=3)
    assert len(de.detect_brute_force(failures(3, 10), rules[de.BRUTE_FORCE])) == 1


# --- Rule SS-002: suspicious successful login ----------------------------------

def test_success_after_failures():
    events = failures(3, 30) + [ev(10, 120, status="SUCCESS", ip="198.51.100.7")]
    findings = de.detect_suspicious_success(events, de.DEFAULT_RULES[de.SUSPICIOUS_SUCCESS])
    assert len(findings) == 1
    f = findings[0]
    assert f.usernames == ["alice"]
    assert f.event_ids == [1, 2, 3, 10]
    assert f.source_ip == "198.51.100.7"
    assert "203.0.113.5" in f.description


def test_success_after_too_few_failures():
    events = failures(2, 30) + [ev(10, 100, status="SUCCESS")]
    assert de.detect_suspicious_success(events, de.DEFAULT_RULES[de.SUSPICIOUS_SUCCESS]) == []


def test_success_long_after_failures():
    events = failures(3, 10) + [ev(10, 10 * 60, status="SUCCESS")]
    assert de.detect_suspicious_success(events, de.DEFAULT_RULES[de.SUSPICIOUS_SUCCESS]) == []


def test_failures_before_earlier_success_are_not_reused():
    events = failures(3, 10) + [ev(10, 40, status="SUCCESS"), ev(11, 60, status="SUCCESS")]
    findings = de.detect_suspicious_success(events, de.DEFAULT_RULES[de.SUSPICIOUS_SUCCESS])
    assert len(findings) == 1


# --- Rule MA-003: multiple accounts targeted ----------------------------------

def test_multiple_accounts_targeted():
    events = [ev(i, i * 50, username=f"user{i}") for i in range(5)]
    findings = de.detect_multi_account(events, de.DEFAULT_RULES[de.MULTI_ACCOUNT])
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert len(findings[0].usernames) == 5
    assert "password-spraying" in findings[0].description


def test_four_accounts_is_not_enough():
    events = [ev(i, i * 50, username=f"user{i}") for i in range(4)]
    assert de.detect_multi_account(events, de.DEFAULT_RULES[de.MULTI_ACCOUNT]) == []


def test_same_user_repeated_does_not_count_as_many_accounts():
    events = failures(8, 10)
    assert de.detect_multi_account(events, de.DEFAULT_RULES[de.MULTI_ACCOUNT]) == []


# --- Rule HF-004: unusual frequency -------------------------------------------

def test_unusual_frequency():
    events = [ev(i, i * 20, status="SUCCESS" if i % 3 else "FAILED") for i in range(10)]
    findings = de.detect_high_frequency(events, de.DEFAULT_RULES[de.HIGH_FREQUENCY])
    assert len(findings) == 1 and findings[0].severity == "MEDIUM"


def test_normal_frequency():
    events = [ev(i, i * 20, status="SUCCESS") for i in range(9)]
    assert de.detect_high_frequency(events, de.DEFAULT_RULES[de.HIGH_FREQUENCY]) == []


# --- Rule DF-005: failures from many IPs --------------------------------------

def test_distributed_failures():
    ips = ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    events = [ev(i, i * 60, ip=ips[i % 3]) for i in range(5)]
    findings = de.detect_distributed_failures(events, de.DEFAULT_RULES[de.DISTRIBUTED_FAILURES])
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].source_ip is None


def test_distributed_needs_three_ips():
    ips = ["203.0.113.1", "203.0.113.2"]
    events = [ev(i, i * 60, ip=ips[i % 2]) for i in range(6)]
    assert de.detect_distributed_failures(events, de.DEFAULT_RULES[de.DISTRIBUTED_FAILURES]) == []


# --- engine wiring -------------------------------------------------------------

def test_disabled_rule_is_skipped():
    rules = rules_with(de.BRUTE_FORCE, enabled=False)
    assert de.BRUTE_FORCE not in rule_ids(de.analyze_events(failures(6, 5), rules))


def test_normal_activity_raises_nothing():
    events = []
    for i, user in enumerate(["alice", "bob", "carol"]):
        events.append(ev(i * 10, i * 3600, username=user, ip=f"10.0.0.{i}", status="SUCCESS"))
        events.append(ev(i * 10 + 1, i * 3600 + 7200, username=user, ip=f"10.0.0.{i}", status="SUCCESS"))
    assert de.analyze_events(events) == []


@pytest.mark.parametrize("seed", [1, 7, 42, 2024, 99999])
def test_demo_dataset_triggers_each_rule_exactly_once(seed):
    events = sample_data.to_auth_events(sample_data.generate_demo_dataset(now=datetime(2026, 5, 20, 16, 0), seed=seed))
    counts = Counter(f.rule_id for f in de.analyze_events(events))
    assert counts == Counter({rule: 1 for rule in de.RULE_FUNCTIONS})


@pytest.mark.parametrize("scenario", list(sample_data.SCENARIO_BUILDERS))
def test_each_scenario_triggers_its_own_rule(scenario):
    import random

    events = sample_data.SCENARIO_BUILDERS[scenario](T0, random.Random(3))
    found = rule_ids(de.analyze_events(sample_data.to_auth_events(events)))
    assert found == [sample_data.SCENARIO_RULES[scenario]]


# --- duplicate prevention ------------------------------------------------------

class FakeStore:
    def __init__(self):
        self.alerts = {}
        self.links = {}  # alert_id -> set(event_ids)
        self.flagged = set()

    def alerted_event_ids(self, dedup_key):
        ids = set()
        for alert_id, alert in self.alerts.items():
            if alert["dedup_key"] == dedup_key:
                ids |= self.links[alert_id]
        return ids

    def find_open_alert(self, dedup_key, not_before):
        for alert in self.alerts.values():
            if (alert["dedup_key"] == dedup_key and alert["status"] in de.ACTIVE_STATUSES
                    and alert["window_end"] >= not_before):
                return alert
        return None

    def create_alert(self, finding):
        alert_id = len(self.alerts) + 1
        self.alerts[alert_id] = {"alert_id": alert_id, "dedup_key": finding.dedup_key, "status": "NEW",
                                 "window_end": finding.window_end, "affected_usernames": ""}
        self.links[alert_id] = set(finding.event_ids)
        return alert_id

    def merge_into_alert(self, alert, finding, new_event_ids):
        self.links[alert["alert_id"]] |= set(new_event_ids)
        alert["window_end"] = max(alert["window_end"], finding.window_end)

    def flag_events(self, event_ids, severity):
        self.flagged |= set(event_ids)


def test_reanalysis_does_not_duplicate_alerts():
    store = FakeStore()
    events = failures(6, 10)
    first = de.persist_findings(de.analyze_events(events), store)
    second = de.persist_findings(de.analyze_events(events), store)
    assert first.alerts_created == 1
    assert second.alerts_created == 0 and second.duplicates_skipped == 1
    assert len(store.alerts) == 1
    assert store.flagged == {e.event_id for e in events}


def test_continuing_attack_updates_open_alert():
    store = FakeStore()
    early = failures(6, 10)
    de.persist_findings(de.analyze_events(early), store)
    later = early + [ev(100 + i, 60 + i * 10) for i in range(6)]  # same burst keeps going
    brute_force_only = [f for f in de.analyze_events(later) if f.rule_id == de.BRUTE_FORCE]
    summary = de.persist_findings(brute_force_only, store)
    assert summary.alerts_created == 0 and summary.alerts_updated == 1
    assert len(store.alerts) == 1
    assert len(store.links[1]) == 12


def test_new_attack_after_resolution_creates_new_alert():
    store = FakeStore()
    early = failures(6, 10)
    de.persist_findings(de.analyze_events(early), store)
    store.alerts[1]["status"] = "RESOLVED"
    later = early + [ev(200 + i, 3600 + i * 10) for i in range(6)]
    summary = de.persist_findings(de.analyze_events(later), store)
    assert summary.alerts_created == 1
    assert len(store.alerts) == 2
    assert store.links[2] == {200 + i for i in range(6)}


def test_find_bursts_merges_overlapping_windows():
    events = failures(8, 20)
    bursts = de.find_bursts(events, timedelta(seconds=120), lambda w: len(w) >= 5)
    assert len(bursts) == 1 and len(bursts[0]) == 8
