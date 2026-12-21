"""Parser for common Linux OpenSSH auth.log entries."""
from __future__ import annotations
import re
from datetime import datetime
from typing import Optional

# Example: Dec 21 10:15:01 host sshd[123]: Failed password for alice from 203.0.113.10 port 22 ssh2
TIMESTAMP_RE = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
IP_RE = re.compile(r"\bfrom\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+\d+", re.IGNORECASE)
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from", re.IGNORECASE)
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from", re.IGNORECASE)
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from", re.IGNORECASE)


def parse_line(line: str, year: int) -> Optional[dict]:
    """Return a normalized event, or None when the line is not a supported SSH event."""
    timestamp_match = TIMESTAMP_RE.search(line)
    ip_match = IP_RE.search(line)
    if not timestamp_match or not ip_match:
        return None
    try:
        timestamp = datetime.strptime(f"{year} {timestamp_match.group('timestamp')}", "%Y %b %d %H:%M:%S")
        import ipaddress
        ip = str(ipaddress.ip_address(ip_match.group("ip")))
    except (ValueError, TypeError):
        return None

    failed = FAILED_RE.search(line)
    accepted = ACCEPTED_RE.search(line)
    invalid = INVALID_USER_RE.search(line)
    if failed:
        return {"timestamp": timestamp, "event_type": "failed", "username": failed.group("user"), "ip": ip, "raw": line.rstrip()}
    if accepted:
        return {"timestamp": timestamp, "event_type": "success", "username": accepted.group("user"), "ip": ip, "raw": line.rstrip()}
    if invalid:
        return {"timestamp": timestamp, "event_type": "invalid_user", "username": invalid.group("user"), "ip": ip, "raw": line.rstrip()}
    return None


def parse_file(path: str, year: int) -> list[dict]:
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            event = parse_line(line, year)
            if event:
                event["line_number"] = line_number
                events.append(event)
    return sorted(events, key=lambda event: event["timestamp"])
