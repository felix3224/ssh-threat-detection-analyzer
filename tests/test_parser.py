from src.log_parser import parse_line


def test_parse_failed_password():
    line = "Dec 21 10:15:01 lab sshd[123]: Failed password for alice from 203.0.113.10 port 22 ssh2"
    event = parse_line(line, 2026)
    assert event["event_type"] == "failed"
    assert event["username"] == "alice"
    assert event["ip"] == "203.0.113.10"


def test_ignore_unrelated_line():
    assert parse_line("Dec 21 10:15:01 lab systemd[1]: Started session", 2026) is None
