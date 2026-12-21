from datetime import datetime, timedelta
from src.detector import detect


def test_detect_brute_force():
    start = datetime(2026, 12, 21, 10, 0, 0)
    events = [{"ip": "203.0.113.10", "username": "admin", "event_type": "failed", "timestamp": start + timedelta(seconds=i * 20)} for i in range(10)]
    findings = detect(events)
    assert any(item["type"] == "SSH Brute Force" for item in findings)


def test_detect_password_spraying():
    start = datetime(2026, 12, 21, 10, 0, 0)
    users = ["alice", "bob", "carol", "dave", "erin"] * 2
    events = [{"ip": "198.51.100.20", "username": user, "event_type": "failed", "timestamp": start + timedelta(seconds=i)} for i, user in enumerate(users)]
    findings = detect(events)
    assert any(item["type"] == "Password Spraying" for item in findings)


def test_successful_login_after_two_failures_is_low():
    start = datetime(2026, 12, 21, 10, 0, 0)
    events = [
        {"ip": "192.0.2.55", "username": "alice", "event_type": "failed", "timestamp": start},
        {"ip": "192.0.2.55", "username": "alice", "event_type": "failed", "timestamp": start + timedelta(seconds=20)},
        {"ip": "192.0.2.55", "username": "alice", "event_type": "success", "timestamp": start + timedelta(seconds=40)},
    ]

    finding = next(item for item in detect(events) if item["type"] == "Successful Login After Failures")

    assert finding["attempts_before_success"] == 2
    assert finding["severity"] == "LOW"


def test_successful_login_after_three_failures_is_high():
    start = datetime(2026, 12, 21, 10, 0, 0)
    events = [
        {"ip": "192.0.2.55", "username": "alice", "event_type": "failed", "timestamp": start + timedelta(seconds=i * 20)}
        for i in range(3)
    ]
    events.append({
        "ip": "192.0.2.55",
        "username": "alice",
        "event_type": "success",
        "timestamp": start + timedelta(seconds=60),
    })

    finding = next(item for item in detect(events) if item["type"] == "Successful Login After Failures")

    assert finding["attempts_before_success"] == 3
    assert finding["severity"] == "HIGH"
