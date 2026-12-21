# SSH Threat Detection Analyzer

## Features

- Parse common OpenSSH `Failed password`, `Accepted ...`, and `Invalid user` log entries.
- Count and correlate failed and successful SSH authentication events.
- Detect repeated failures in a configurable time window (brute-force heuristic).
- Detect one source IP failing against multiple usernames (password-spraying heuristic).
- Flag successful authentication following failed attempts from the same IP.
- Export JSON and optional CSV reports.
- Optional VirusTotal IP reputation enrichment, with a conservative per-run lookup limit.
- Application logging and automated tests.

## Como funciona

```mermaid
flowchart TD
    A["openssh_2k.log (OpenSSH)"] --> B["log_parser.py\nExtrai timestamp, IP, usuário e tipo"]
    B -->|"failed e success\n(invalid_user é apenas contado)"| C["detector.py\nRegras de detecção"]

    C --> D1["SSH Brute Force\n (HIGH)"]
    C --> D2["Password Spraying\n (MEDIUM)"]
    C --> D3["Successful Login After Failures\n (LOW/HIGH)"]

    D1 & D2 & D3 --> E{"Flag --virustotal?"}
    E -->|"Sim"| F["virustotal.py\nConsulta IPs públicos únicos\n(limite padrão: 4; 1ª detecção por IP)"]
    E -->|"Não"| G["reporter.py\nMonta relatório"]
    F --> G

    G --> H1["JSON (reports/report.json)"]
    G --> H2["CSV opcional (--csv)"]
```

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

## Execute

```bash
python -m src.main --file logs/openssh_2k.log
```

**Observed summary:** `524` events processed, `6` **SSH Brute Force** detections (`HIGH`), and `4` **Password Spraying** detections (`MEDIUM`).

<details>
<summary>View full terminal output</summary>

```text
========================================
       SSH THREAT DETECTION ANALYZER
========================================

[+] Arquivo analisado: logs/openssh_2k.log
[+] Eventos processados: 524

[!] DETECÇÕES ENCONTRADAS

IP: 103.99.0.122
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 30
Intervalo: 5 minutos

IP: 112.95.230.3
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 26
Intervalo: 5 minutos

IP: 183.62.140.253
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 147
Intervalo: 5 minutos

IP: 185.190.58.151
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 16
Intervalo: 5 minutos

IP: 187.141.143.180
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 57
Intervalo: 5 minutos

IP: 5.188.10.180
Tipo: SSH Brute Force
Severidade: HIGH
Tentativas: 17
Intervalo: 5 minutos

IP: 103.99.0.122
Tipo: Password Spraying
Severidade: MEDIUM
Tentativas: 46
Usuários atingidos: 19

IP: 183.62.140.253
Tipo: Password Spraying
Severidade: MEDIUM
Tentativas: 286
Usuários atingidos: 10

IP: 187.141.143.180
Tipo: Password Spraying
Severidade: MEDIUM
Tentativas: 80
Usuários atingidos: 28

IP: 5.188.10.180
Tipo: Password Spraying
Severidade: MEDIUM
Tentativas: 17
Usuários atingidos: 6

[+] Relatório gerado: reports/report.json
[+] Análise concluída.
```

</details>

## Optional VirusTotal enrichment

1. Copy `.env.example` to `.env`.
2. Put your own key in `VT_API_KEY`.
3. Execute:

```bash
python -m src.main --file logs/openssh_2k.log --year 2026 --virustotal --vt-limit 4
```

The integration uses `GET /api/v3/ip_addresses/{ip}` and the `x-apikey` header. The public API quota is low (the official overview currently documents up to 4 requests in a one-minute period for the public API), so the tool defaults to at most four unique IP lookups per run. It skips private, reserved, and other non-globally-routable IP addresses. It does not request rescans.

VirusTotal enrichment is optional. A missing API key does not prevent local log analysis. HTTP 429 and other request errors are recorded in the report rather than silently treated as a clean verdict.

## Useful options

```bash
python -m src.main --file /var/log/openssh_2k.log --year 2026
python -m src.main --file logs/openssh_2k.log --year 2026 --brute-threshold 8 --window 3
python -m src.main --file logs/openssh_2k.log --year 2026 --spray-users 6 --spray-attempts 12
python -m src.main --file logs/openssh_2k.log --year 2026 --json reports/lab.json --csv reports/lab.csv
```

Linux logs commonly omit the year. Pass `--year` matching the log's year; the default is the current year. For rotated logs spanning New Year, this first version needs a future enhancement to infer the year across the rotation boundary.

## Execute tests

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
reports/   generated JSON/CSV reports
logs/      application log
tests/     automated tests
```

## API reference

- [VirusTotal: Get an IP address report](https://docs.virustotal.com/reference/ip-info)
- [VirusTotal: API overview and quotas](https://docs.virustotal.com/docs/api-overview)
