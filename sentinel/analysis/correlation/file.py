import logging

import pandas as pd

from sentinel.logger import detail
from sentinel.sources.virustotal import VirusTotalClient

logger = logging.getLogger(__name__)


def file_hashes(events: pd.DataFrame):
    digests = events["sha256"].where(events["event_type"] == "fileinfo")
    return [
        (digest, count)
        for digest, count in digests.value_counts().items()
        if isinstance(digest, str)
    ]


def correlate_files(
    events: pd.DataFrame, client: VirusTotalClient, checks=None
) -> pd.DataFrame:
    """Один отчёт на SHA-256, даже если у копий разные имена."""
    digests = events["sha256"].where(events["event_type"] == "fileinfo")
    reports = {}
    for digest, count in file_hashes(events) if checks is None else checks:
        report = client.check_hash(digest)
        reports[digest] = report
        detail(
            logger,
            "SHA-256 %s | передач: %d | VirusTotal: %s | malicious: %s | suspicious: %s",
            digest,
            count,
            report["status"],
            report.get("malicious", "—"),
            report.get("suspicious", "—"),
        )

    result = events.copy()
    result["file_vt"] = [reports.get(digest) for digest in digests]
    return result
