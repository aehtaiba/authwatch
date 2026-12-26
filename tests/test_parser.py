"""Tests for parse_auth_log: every event type, extracted fields, and ignored lines."""

from datetime import datetime
from authwatch.parser import parse_auth_log

SAMPLE = "tests/sample_auth.log"


def test_finds_each_event_type_in_order():
    types = [e["type"] for e in parse_auth_log(SAMPLE)]
    assert types == ["invalid", "failed", "failed", "penalty", "accepted"]


def test_ignores_unrelated_lines():
    # The sudo line at the top is not an SSH login event
    assert len(parse_auth_log(SAMPLE)) == 5


def test_extracts_user_ip_and_time():
    event = parse_auth_log(SAMPLE)[2]
    assert event["user"] == "testuser"
    assert event["ip"] == "10.0.0.5"
    assert event["time"] == datetime.fromisoformat("2026-12-25T14:00:03+00:00")


def test_penalty_has_no_user():
    penalty = parse_auth_log(SAMPLE)[3]
    assert penalty["user"] is None
    assert penalty["ip"] == "10.0.0.5"