import ipaddress
import os
import requests

BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"


def lookup_ip(ip: str, api_key: str | None = None, timeout: int = 15) -> dict:
    api_key = api_key or os.getenv("VT_API_KEY")
    if not api_key:
        return {"status": "skipped", "reason": "VT_API_KEY is not configured"}
    parsed = ipaddress.ip_address(ip)
    # Avoid spending quota and disclosing non-routable lab/test addresses.
    if not parsed.is_global:
        return {"status": "skipped", "reason": "IP is not globally routable"}
    response = requests.get(
        BASE_URL.format(parsed),
        headers={"x-apikey": api_key, "accept": "application/json"},
        timeout=timeout,
    )
    if response.status_code == 404:
        return {"status": "not_found", "ip": str(parsed)}
    if response.status_code == 429:
        return {"status": "error", "reason": "VirusTotal API quota/rate limit reached"}
    response.raise_for_status()
    attributes = response.json().get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    return {
        "status": "found",
        "ip": str(parsed),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attributes.get("reputation"),
        "last_analysis_date": attributes.get("last_analysis_date"),
    }


def enrich_detections(detections: list[dict], limit: int = 4) -> list[dict]:
    """Query at most `limit` unique detected IPs; default respects public API's low quota."""
    seen = set()
    queried = 0
    for detection in detections:
        ip = detection["ip"]
        if ip in seen:
            continue
        seen.add(ip)
        if queried >= limit:
            detection["virustotal"] = {
                "status": "skipped",
                "reason": f"Per-run lookup limit ({limit}) reached",
            }
            continue
        try:
            detection["virustotal"] = lookup_ip(ip)
            # Count only actual outbound requests; non-global addresses are skipped.
            if detection["virustotal"].get("status") not in ("skipped",):
                queried += 1
        except requests.RequestException as exc:
            detection["virustotal"] = {"status": "error", "reason": str(exc)}
            queried += 1
        except ValueError as exc:
            detection["virustotal"] = {"status": "skipped", "reason": str(exc)}
    return detections
