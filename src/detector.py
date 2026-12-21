"""Rule-based SSH threat detection. Thresholds are configurable."""

from collections import defaultdict
from datetime import timedelta


def detect(
    events: list[dict],
    brute_force_threshold: int = 10,
    window_minutes: int = 5,
    spraying_user_threshold: int = 5,
    spraying_attempt_threshold: int = 10,
) -> list[dict]:

    failures_by_ip = defaultdict(list)
    successes_by_ip = defaultdict(list)
    for event in events:
        if event["event_type"] == "failed":
            failures_by_ip[event["ip"]].append(event)
        elif event["event_type"] == "success":
            successes_by_ip[event["ip"]].append(event)

    detections = []
    window = timedelta(minutes=window_minutes)
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda item: item["timestamp"])
        # Sliding window: find the densest set of failures within configured duration.
        left = 0
        best = []
        for right, event in enumerate(failures):
            while event["timestamp"] - failures[left]["timestamp"] > window:
                left += 1
            candidate = failures[left : right + 1]
            if len(candidate) > len(best):
                best = candidate
        if len(best) >= brute_force_threshold:
            detections.append(
                {
                    "ip": ip,
                    "type": "SSH Brute Force",
                    "attempts": len(best),
                    "window_minutes": window_minutes,
                    "first_seen": best[0]["timestamp"].isoformat(sep=" "),
                    "last_seen": best[-1]["timestamp"].isoformat(sep=" "),
                    "severity": "HIGH",
                    "evidence": "Repeated failed logins in a short time window.",
                }
            )

        users = sorted({event["username"] for event in failures})
        if (
            len(users) >= spraying_user_threshold
            and len(failures) >= spraying_attempt_threshold
        ):
            detections.append(
                {
                    "ip": ip,
                    "type": "Password Spraying",
                    "users_targeted": len(users),
                    "usernames": users,
                    "attempts": len(failures),
                    "severity": "MEDIUM",
                    "evidence": "Failed logins targeting multiple usernames from one source IP.",
                }
            )

        if successes_by_ip.get(ip):
            correlated = []
            for success in sorted(
                successes_by_ip[ip], key=lambda item: item["timestamp"]
            ):
                preceding_failures = [
                    event
                    for event in failures
                    if event["timestamp"] <= success["timestamp"]
                ]
                if preceding_failures:
                    correlated.append((success, preceding_failures))
            if correlated:
                success, preceding_failures = correlated[0]
                attempts = len(preceding_failures)
                if attempts >= 3:
                    severity = "HIGH"
                else:
                    severity = "LOW"
                detections.append(
                    {
                        "ip": ip,
                        "type": "Successful Login After Failures",
                        "attempts_before_success": attempts,
                        "username": success["username"],
                        "success_time": success["timestamp"].isoformat(sep=" "),
                        "severity": severity,
                        "evidence": f"A successful SSH login followed {attempts} failed attempt(s) from the same IP. Validate whether this is expected.",
                    }
                )
    return sorted(
        detections,
        key=lambda item: (item["severity"] != "HIGH", item["ip"], item["type"]),
    )
