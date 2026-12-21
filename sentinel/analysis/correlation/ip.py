import logging
from collections import Counter
from ipaddress import ip_address

import pandas as pd

from sentinel.logger import detail
from sentinel.sources.virustotal import VirusTotalClient, is_public

logger = logging.getLogger(__name__)


def public_ips(events: pd.DataFrame):
    alerts = events["event_type"] == "alert"
    counts = Counter()
    for src, dest in events.loc[alerts, ["src_ip", "dest_ip"]].itertuples(index=False):
        # Один адрес может встречаться с обеих сторон одного события.
        counts.update(dict.fromkeys((src, dest), 1))

    return [
        (ip, count) for ip, count in counts.most_common() if is_public(ip_address(ip))
    ]


def correlate_ips(
    events: pd.DataFrame, client: VirusTotalClient, checks=None
) -> pd.DataFrame:
    """Сопоставляет срабатывания Suricata с отчётами VirusTotal по обоим IP."""
    result = events.copy()
    alerts = events["event_type"] == "alert"
    reports = {}
    for ip, count in public_ips(events) if checks is None else checks:
        report = client.check_ip(ip)
        reports[ip] = report
        detail(
            logger,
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
    detail(
        logger,
        "Срабатываний: %d | уникальных публичных IP: %d",
        alerts.sum(),
        len(reports),
    )
    return result
