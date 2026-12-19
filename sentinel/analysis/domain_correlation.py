import logging
from collections import Counter

import pandas as pd

from sentinel.sources.virustotal import VirusTotalClient, normalize_domain

logger = logging.getLogger(__name__)


def correlate_domains(events: pd.DataFrame, client: VirusTotalClient) -> pd.DataFrame:
    """Связывает DNS-запросы с отчётами по каждому имени в запросе."""
    groups = []
    counts = Counter()
    for kind, names in zip(events["event_type"], events["domains"]):
        domains = {}
        if kind == "dns":
            for name in names:
                domain = normalize_domain(name)
                if domain:
                    domains[domain] = None
        groups.append(list(domains))
        counts.update(domains.keys())

    reports = {}
    for domain, count in counts.most_common():
        report = client.check_domain(domain)
        reports[domain] = report
        logger.info(
            "%s | DNS-запросов: %d | VirusTotal: %s | malicious: %s | suspicious: %s",
            domain,
            count,
            report["status"],
            report.get("malicious", "—"),
            report.get("suspicious", "—"),
        )

    result = events.copy()
    result["domain_vt"] = [{name: reports[name] for name in group} for group in groups]
    return result
