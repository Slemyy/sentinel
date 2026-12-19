import logging

import pandas as pd

from sentinel.sources.virustotal import VirusTotalClient

logger = logging.getLogger(__name__)


def correlate_files(events: pd.DataFrame, client: VirusTotalClient) -> pd.DataFrame:
    """Один отчёт на SHA-256, даже если у копий разные имена."""
    digests = events["sha256"].where(events["event_type"] == "fileinfo")
    reports = {}
    for digest, count in digests.value_counts().items():
        if not isinstance(digest, str):
            continue
        report = client.check_hash(digest)
        reports[digest] = report
        logger.info(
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
