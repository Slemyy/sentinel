import logging
from collections import Counter

from sentinel.analysis.detection.command import collect_threats, detection_parser
from sentinel.cli import run
from sentinel.config import Settings

logger = logging.getLogger("sentinel.analysis.detection")


def main(settings: Settings) -> None:
    args = detection_parser(settings).parse_args()
    threats = collect_threats(args, settings)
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
