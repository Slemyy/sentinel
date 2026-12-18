import logging

import pandas as pd

from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger(__name__)


def correlate_cves(events: pd.DataFrame, client: VulnersClient) -> pd.DataFrame:
    """Привязывает ответы Vulners к событиям, сохраняя статус каждой CVE."""
    result = events.copy()
    groups = [
        ids if kind == "alert" else []
        for kind, ids in zip(events["event_type"], events["cves"])
    ]
    unique = list(dict.fromkeys(cve for group in groups for cve in group))
    reports = client.check_cves(unique) if unique else {}
    for cve in unique:
        report = reports.get(cve, {"status": "not_found"})
        logger.info(
            "%s | Vulners: %s | CVSS: %s",
            cve,
            report["status"],
            report.get("cvss", "—"),
        )

    # При частичном ответе учитываем известные оценки, включая нулевую.
    details = []
    maxima = []
    for group in groups:
        matches = {cve: reports.get(cve, {"status": "not_found"}) for cve in group}
        scores = [
            report["cvss"]
            for report in matches.values()
            if report["status"] in ("ok", "cached") and report.get("cvss") is not None
        ]
        details.append(matches)
        maxima.append(max(scores, default=None))

    result["vulners"] = details
    result["max_cvss"] = pd.array(maxima, dtype="Float64")
    logger.info(
        "Уникальных CVE: %d | событий с оценкой: %d",
        len(unique),
        result["max_cvss"].count(),
    )
    return result
