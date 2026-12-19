from __future__ import annotations

from sentinel.config import Settings


def detect_vulnerabilities(reports: dict, settings: Settings) -> dict[str, list[str]]:
    """Проверяет каждую CVE отдельно, сохраняя все причины её отбора."""
    findings = {}
    for cve, report in reports.items():
        reasons = []
        cvss = report.get("cvss")
        epss = report.get("epss")
        if cvss is not None and cvss >= settings.cvss_threshold:
            reasons.append("cvss")
        if epss is not None and epss >= settings.epss_threshold:
            reasons.append("epss")
        if report.get("kev_status") == "confirmed":
            reasons.append("kev")
        if reasons:
            findings[cve] = reasons
    return findings
