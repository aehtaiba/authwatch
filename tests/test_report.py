"""Tests for build_report: verdict, summary and empty sections."""

from authwatch.report import build_report

ALERT = {'severity': "HIGH", 'rule': "Brute force", 'ip': "1.1.1.1", 'details': "5 failed logins within 60 seconds", "fix": "Block this IP"}


def test_report_with_no_alerts_says_so():
    assert "No attacks detected" in build_report([], "test.log")


def test_report_shows_highest_severity_in_verdict():
    assert "Highest severity: HIGH" in build_report([ALERT], "test.log")


def test_report_list_alert_and_empty_levels():
    report = build_report([ALERT], "test.log")
    assert "### Brute force (1.1.1.1)" in report
    assert "- LOW: 0" in report
    assert "- None found" in report