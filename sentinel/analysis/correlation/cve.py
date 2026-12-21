import logging

import pandas as pd

from sentinel.logger import detail
from sentinel.sources.vulners import VulnersClient, log_report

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
        log_report(cve, report)

    # При частичном ответе учитываем известные оценки, включая нулевую.
    details = []
    maxima = []
    epss_maxima = []
    kev_cves = []
    for group in groups:
        matches = {cve: reports.get(cve, {"status": "not_found"}) for cve in group}
        scores = [
            report["cvss"]
            for report in matches.values()
            if report["status"] in ("ok", "cached") and report.get("cvss") is not None
        ]
        # EPSS и KEV могут быть доступны даже без CVSS.
        probabilities = [
            r["epss"] for r in matches.values() if r.get("epss") is not None
        ]
        epss_maxima.append(max(probabilities, default=None))
        kev_cves.append(
            [cve for cve, r in matches.items() if r.get("kev_status") == "confirmed"]
        )
        details.append(matches)
        maxima.append(max(scores, default=None))

    result["vulners"] = details
    result["max_cvss"] = pd.array(maxima, dtype="Float64")
    result["max_epss"] = pd.array(epss_maxima, dtype="Float64")
    result["kev_cves"] = kev_cves
    detail(
        logger,
        "Уникальных CVE: %d | событий с CVSS: %d | с EPSS: %d | с KEV: %d",
        len(unique),
        result["max_cvss"].count(),
        result["max_epss"].count(),
        sum(bool(ids) for ids in kev_cves),
    )
    return result
