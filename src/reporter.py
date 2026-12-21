import csv
import json
from datetime import datetime
from pathlib import Path


def build_report(source: str, events: list[dict], detections: list[dict]) -> dict:
    return {
        "tool": "SSH Threat Detection Analyzer",
        "generated_at": datetime.now().astimezone().isoformat(),
        "source_file": source,
        "events_processed": len(events),
        "detections_count": len(detections),
        "detections": detections,
        "note": "Rule-based findings require analyst validation; VirusTotal is enrichment, not proof of compromise."
    }


def write_json(report: dict, path: str) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as output:
        json.dump(report, output, indent=4, ensure_ascii=False)


def write_csv(detections: list[dict], path: str) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fields = ["ip", "type", "severity", "attempts", "users_targeted", "window_minutes", "evidence"]
    with destination.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(detections)
