import argparse
import logging
from collections import Counter
from dataclasses import replace
from pathlib import Path

from sentinel.analysis.correlation import correlate_events
from sentinel.analysis.detection import detect_threats
from sentinel.cli import run
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger("sentinel.analysis.detection")


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(description="Обнаружение потенциальных угроз")
    parser.add_argument(
        "--log", type=Path, default=settings.suricata_log_path, help="Путь к EVE JSON"
    )
    parser.add_argument(
        "--domains", action="store_true", help="Проверять домены через VirusTotal"
    )
    parser.add_argument(
        "--hashes", action="store_true", help="Проверять SHA-256 через VirusTotal"
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Использовать только журнал и свежие данные SQLite",
    )
    args = parser.parse_args()
    events = load_events(args.log)
    if events.empty:
        logger.warning("Нет событий для анализа")
        return

    if args.offline:
        settings = replace(settings, virustotal_api_key="", vulners_api_key="")
    enriched = correlate_events(
        events,
        VirusTotalClient(settings),
        VulnersClient(settings),
        domains=args.domains,
        hashes=args.hashes,
    )
    threats = detect_threats(enriched, settings)
    for threat in threats:
        details = []
        if threat.kind == "dns_anomaly":
            details.append(f"пик запросов: {threat.metrics['peak_requests']}")
            for parent, count in threat.metrics["subdomains"].items():
                details.append(f"{parent}: {count} поддоменов")
        elif threat.kind == "suricata_alert":
            details.append(f"{threat.src_ip} → {threat.dest_ip}")
            details.extend(threat.metrics["cve_reasons"])
        else:
            details.extend(f"{k}={v}" for k, v in threat.metrics.items())
        logger.warning(
            "%s | %s | %s | событий: %d | %s | %s",
            threat.start,
            threat.kind,
            threat.subject,
            threat.event_count,
            ", ".join(threat.reasons),
            ", ".join(details),
        )
    logger.info(
        "Обнаружений: %d | по типам: %s",
        len(threats),
        dict(Counter(t.kind for t in threats)),
    )


if __name__ == "__main__":
    raise SystemExit(run(main))
