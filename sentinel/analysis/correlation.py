import argparse
import logging
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

import pandas as pd

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient, is_public

logger = logging.getLogger("sentinel.analysis.correlation")


def correlate_events(events: pd.DataFrame, client: VirusTotalClient) -> pd.DataFrame:
    """Сопоставляет срабатывания Suricata с отчётами VirusTotal по обоим IP."""
    result = events.copy()
    alerts = events["event_type"] == "alert"
    counts = Counter()
    for src, dest in events.loc[alerts, ["src_ip", "dest_ip"]].itertuples(index=False):
        # Один адрес может встречаться с обеих сторон одного события.
        counts.update(dict.fromkeys((src, dest), 1))

    reports = {}
    for ip, count in counts.most_common():
        if not is_public(ip_address(ip)):
            continue
        report = client.check_ip(ip)
        reports[ip] = report
        logger.info(
            "%s | срабатываний: %d | VirusTotal: %s | malicious: %s | suspicious: %s",
            ip,
            count,
            report["status"],
            report.get("malicious", "—"),
            report.get("suspicious", "—"),
        )

    # DNS-запросы сохраняем для анализа частоты, даже если IP встречался в alert.
    for side in ("src", "dest"):
        result[f"{side}_vt"] = [
            reports.get(ip) if alert else None
            for ip, alert in zip(events[f"{side}_ip"], alerts)
        ]
    logger.info(
        "Срабатываний: %d | уникальных публичных IP: %d", alerts.sum(), len(reports)
    )
    return result


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(description="Сопоставление Suricata и VirusTotal")
    parser.add_argument(
        "--log", type=Path, default=settings.suricata_log_path, help="Путь к EVE JSON"
    )
    args = parser.parse_args()
    events = load_events(args.log)
    if events.empty:
        logger.warning("Нет событий для анализа")
        return
    correlate_events(events, VirusTotalClient(settings))


if __name__ == "__main__":
    raise SystemExit(run(main))
