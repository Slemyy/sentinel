import logging
from collections import Counter

import pandas as pd

from sentinel.logger import detail
from sentinel.sources.virustotal import VirusTotalClient, normalize_domain

logger = logging.getLogger(__name__)


def domain_groups(events: pd.DataFrame):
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

    return groups, counts.most_common()


def correlate_domains(
    events: pd.DataFrame, client: VirusTotalClient, groups=None, checks=None
) -> pd.DataFrame:
    """Связывает DNS-запросы с отчётами по каждому имени в запросе."""
    if groups is None or checks is None:
        groups, checks = domain_groups(events)
    reports = {}
    for domain, count in checks:
        report = client.check_domain(domain)
        reports[domain] = report
        detail(
            logger,
            "%s | DNS-запросов: %d | VirusTotal: %s | malicious: %s | suspicious: %s",
            domain,
            count,
            report["status"],
            report.get("malicious", "—"),
            report.get("suspicious", "—"),
        )

    result = events.copy()
    result["domain_vt"] = pd.Series(
        [{name: reports[name] for name in group} for group in groups],
        index=events.index,
        dtype=object,
    )
    return result
