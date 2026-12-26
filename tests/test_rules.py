"""Tests for the detection rules, using events built in code."""

from datetime import datetime, timedelta, timezone

from authwatch.rules import detect_brute_force, detect_compromise, detect_slow_brute_force, detect_username_guessing, group_by_ip, detect_penalties, run_all_rules

START = datetime(2026, 12, 25, 14, 0, 0, tzinfo=timezone.utc)


def make_event(event_type, ip, seconds, user="testuser"):
    """Build one event, `seconds` after START."""
    return {"type": event_type, "user": user, "ip": ip, "time": START + timedelta(seconds=seconds)}


def failures(ip, count, gap, start=0):
    """Build `count` failed logins from one IP, `gap` seconds apart."""
    return [make_event("failed", ip, start + i * gap) for i in range(count)]


def test_group_by_ip_separates_ips():
    events = failures("1.1.1.1", 2, 1) + failures("2.2.2.2", 3, 1)
    groups = group_by_ip(events)
    assert len(groups["1.1.1.1"]) == 2
    assert len(groups["2.2.2.2"]) == 3


def test_compromise_flags_login_after_failures():
    events = failures("1.1.1.1", 5, 1) + [make_event("accepted", "1.1.1.1", 10)]
    alerts = detect_compromise(group_by_ip(events))
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"


def test_compromise_ignores_login_before_failures():
    # Your real log had this case: a normal login came before the attack
    events = [make_event("accepted", "1.1.1.1", 0)] + failures("1.1.1.1", 5, 1, start=10)
    assert detect_compromise(group_by_ip(events)) == []


def test_brute_force_flags_fast_failures():
    alerts = detect_brute_force(group_by_ip(failures("1.1.1.1", 5, 1)))
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"


def test_brute_force_ignores_slow_failures():
    # 5 failures one minute apart span 240 seconds, too slow for this rule
    assert detect_brute_force(group_by_ip(failures("1.1.1.1", 5, 60))) == []


def test_slow_brute_force_flags_spread_out_failures():
    alerts = detect_slow_brute_force(group_by_ip(failures("1.1.1.1", 5, 60)))
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "LOW"


def test_slow_brute_force_skips_fast_attackers():
    # Already caught by detect_brute_force, so it shouldn't be reported twice
    assert detect_slow_brute_force(group_by_ip(failures("1.1.1.1", 5, 1))) == []


def test_username_guessing_lists_unique_names():
    events = [make_event("invalid", "1.1.1.1", i, user=name)
              for i, name in enumerate(["oracle", "admin", "oracle"])]
    alerts = detect_username_guessing(group_by_ip(events))
    assert alerts[0]["details"] == "Tried 2 non-existent usernames: admin, oracle"


def test_run_all_rules_returns_most_serious_first():
    events = failures("1.1.1.1", 5, 1) + [make_event("accepted", "1.1.1.1", 10)]
    severities = [a["severity"] for a in run_all_rules(events)]
    assert severities == ["CRITICAL", "HIGH"]


def test_penalties_only_flag_penalised_ips():
    events = [make_event("penalty", "1.1.1.1", 0, user=None),
              make_event("failed", "2.2.2.2", 1)]
    alerts = detect_penalties(group_by_ip(events))
    assert len(alerts) == 1
    assert alerts[0]["ip"] == "1.1.1.1"