from __future__ import annotations
import argparse
import logging
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from .detector import detect
from .log_parser import parse_file
from .reporter import build_report, write_csv, write_json
from .virustotal import enrich_detections

BANNER = """
========================================
       SSH THREAT DETECTION ANALYZER
========================================
"""


def parse_args():
    parser = argparse.ArgumentParser(description="Analyze Linux SSH authentication logs.")
    parser.add_argument("--file", required=True, help="Path to auth.log")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Year used to parse syslog timestamps (default: current year)")
    parser.add_argument("--json", default="reports/report.json", help="JSON report path")
    parser.add_argument("--csv", default=None, help="Optional CSV report path")
    parser.add_argument("--brute-threshold", type=int, default=10, help="Failed attempts in the time window")
    parser.add_argument("--window", type=int, default=5, help="Brute-force time window in minutes")
    parser.add_argument("--spray-users", type=int, default=5, help="Distinct usernames for spraying detection")
    parser.add_argument("--spray-attempts", type=int, default=10, help="Minimum failures for spraying detection")
    parser.add_argument("--virustotal", action="store_true", help="Enrich detected public IPs with VirusTotal")
    parser.add_argument("--vt-limit", type=int, default=4, help="Maximum unique IP lookups per run (default: 4)")
    return parser.parse_args()


def main():
    load_dotenv()
    args = parse_args()
    Path("logs").mkdir(exist_ok=True)
    logging.basicConfig(filename="logs/analyzer.log", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    print(BANNER)
    try:
        events = parse_file(args.file, args.year)
        detections = detect(events, args.brute_threshold, args.window,
                            args.spray_users, args.spray_attempts)
        if args.virustotal:
            detections = enrich_detections(detections, max(0, args.vt_limit))
        report = build_report(args.file, events, detections)
        write_json(report, args.json)
        if args.csv:
            write_csv(detections, args.csv)
        print(f"[+] Arquivo analisado: {args.file}")
        print(f"[+] Eventos processados: {len(events)}")
        if detections:
            print("\n[!] DETECÇÕES ENCONTRADAS")
            for item in detections:
                print(f"\nIP: {item['ip']}\nTipo: {item['type']}\nSeveridade: {item['severity']}")
                if "attempts" in item:
                    print(f"Tentativas: {item['attempts']}")
                if "attempts_before_success" in item:
                    print(f"Tentativas antes do acesso: {item['attempts_before_success']}")
                if "window_minutes" in item:
                    print(f"Intervalo: {item['window_minutes']} minutos")
                if "users_targeted" in item:
                    print(f"Usuários atingidos: {item['users_targeted']}")
                if "virustotal" in item:
                    vt = item["virustotal"]
                    print(f"VirusTotal: {vt.get('status')} | malicious={vt.get('malicious', 'n/a')} | suspicious={vt.get('suspicious', 'n/a')}")
        else:
            print("\n[+] Nenhuma regra de detecção foi acionada.")
        print(f"\n[+] Relatório gerado: {args.json}")
        if args.csv:
            print(f"[+] CSV gerado: {args.csv}")
        print("[+] Análise concluída.")
        logging.info("Analysis completed: file=%s events=%d detections=%d", args.file, len(events), len(detections))
    except FileNotFoundError:
        logging.exception("Input file not found: %s", args.file)
        print(f"[ERRO] Arquivo não encontrado: {args.file}")
        raise SystemExit(1)
    except PermissionError:
        logging.exception("Permission denied")
        print("[ERRO] Sem permissão para ler ou gravar um arquivo.")
        raise SystemExit(1)
    except (OSError, ValueError) as exc:
        logging.exception("Analysis failed")
        print(f"[ERRO] Não foi possível concluir a análise: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
