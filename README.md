# SSH Threat Detection Analyzer

A small Python tool for analyzing Linux SSH authentication logs (`auth.log`), detecting suspicious login patterns, and optionally enriching detected public IP addresses with VirusTotal API v3.

> This is a learning/portfolio project. Rule matches are indicators for analyst review, not proof of compromise. Use synthetic logs for testing. VirusTotal documents that queried indicators are added to its dataset, so do not query sensitive or confidential indicators.

## Features

- Parse common OpenSSH `Failed password`, `Accepted ...`, and `Invalid user` log entries.
- Count and correlate failed and successful SSH authentication events.
- Detect repeated failures in a configurable time window (brute-force heuristic).
- Detect one source IP failing against multiple usernames (password-spraying heuristic).
- Flag successful authentication following failed attempts from the same IP.
- Export JSON and optional CSV reports.
- Optional VirusTotal IP reputation enrichment, with a conservative per-run lookup limit.
- Application logging and automated tests.

## Requirements

- Python 3.10+
- pip

## Setup (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Linux/macOS activation:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run with the included synthetic log

```bash
python -m src.main --file samples/auth.log --year 2026
```

The sample uses documentation-only IP ranges. They are intentionally non-routable and will be skipped by the VirusTotal module.

## Optional VirusTotal enrichment

1. Copy `.env.example` to `.env`.
2. Put your own key in `VT_API_KEY`.
3. Run:

```bash
python -m src.main --file samples/auth.log --year 2026 --virustotal --vt-limit 4
```

The integration uses `GET /api/v3/ip_addresses/{ip}` and the `x-apikey` header. The public API quota is low (the official overview currently documents up to 4 requests in a one-minute period for the public API), so the tool defaults to at most four unique IP lookups per run. It skips private, reserved, and other non-globally-routable IP addresses. It does not request rescans.

VirusTotal enrichment is optional. A missing API key does not prevent local log analysis. HTTP 429 and other request errors are recorded in the report rather than silently treated as a clean verdict.

## Useful options

```bash
python -m src.main --file /var/log/auth.log --year 2026
python -m src.main --file samples/auth.log --year 2026 --brute-threshold 8 --window 3
python -m src.main --file samples/auth.log --year 2026 --spray-users 6 --spray-attempts 12
python -m src.main --file samples/auth.log --year 2026 --json reports/lab.json --csv reports/lab.csv
```

Linux logs commonly omit the year. Pass `--year` matching the log's year; the default is the current year. For rotated logs spanning New Year, this first version needs a future enhancement to infer the year across the rotation boundary.

## Run tests

```bash
python -m pytest -q
```

## Detection logic and limitations

- **SSH Brute Force:** the maximum number of failed attempts from one IP inside the configured sliding time window reaches the threshold.
- **Password Spraying:** one IP generates at least the configured number of failed attempts across at least the configured number of distinct usernames. This is a heuristic; it does not prove the attacker used one password per account.
- **Successful Login After Failures:** a successful login from an IP occurs at or after its latest failed attempt. Analysts must inspect timestamps, usernames, source context, and expected administrative activity.

The parser targets common OpenSSH syslog formats, not every Linux distribution, custom log format, journald export, or every authentication method. Detection thresholds should be tuned to the environment. NAT, VPNs, shared jump hosts, and legitimate automation can create false positives. The tool does not block IPs or change host configuration.

## Project structure

```text
src/       parser, detection rules, reporting, VirusTotal integration, CLI
samples/   synthetic auth.log for repeatable tests
reports/   generated JSON/CSV reports
logs/      application log
 tests/    automated tests
```

## API reference

- [VirusTotal: Get an IP address report](https://docs.virustotal.com/reference/ip-info)
- [VirusTotal: API overview and quotas](https://docs.virustotal.com/docs/api-overview)
