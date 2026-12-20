from __future__ import annotations

import csv
from pathlib import Path

from sentinel.reporting.model import Report

COLUMNS = (
    "id",
    "fingerprint",
    "type",
    "subject",
    "start",
    "end",
    "event_count",
    "src_ip",
    "dest_ip",
    "reasons",
    "signature_id",
    "severity",
    "peak_requests",
    "unique_subdomains",
    "malicious",
    "suspicious",
    "cve",
    "selected_cve",
    "cvss",
    "epss",
    "kev_status",
    "risk_score",
    "risk_level",
    "risk_source",
    "action",
    "simulated",
    "telegram_status",
    "message_part",
    "sent_at",
    "error_code",
)


def safe_cell(value):
    # Excel может выполнить текст из журнала как формулу.
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@", "＝", "＋", "－", "＠")
    ):
        return "'" + value
    return value


def csv_row(record: dict) -> dict:
    metrics = record["metrics"]
    risk = record["risk"]
    vulnerabilities = metrics.get("vulnerabilities", {})
    selected = risk["source"]
    if selected not in vulnerabilities:
        # При оценке по сигнатуре выбираем одну CVE с наибольшим известным CVSS.
        selected = max(
            sorted(vulnerabilities),
            key=lambda cve: (
                vulnerabilities[cve]["cvss"]
                if vulnerabilities[cve]["cvss"] is not None
                else -1
            ),
            default=None,
        )
    cve = vulnerabilities.get(selected, {})
    row = {key: record.get(key) for key in COLUMNS}
    for key in (
        "signature_id",
        "severity",
        "peak_requests",
        "unique_subdomains",
        "malicious",
        "suspicious",
    ):
        row[key] = metrics.get(key)
    row.update(
        reasons="|".join(record["reasons"]),
        cve="|".join(sorted(vulnerabilities)),
        selected_cve=selected,
        cvss=cve.get("cvss"),
        epss=cve.get("epss"),
        kev_status=cve.get("kev_status"),
        risk_score=risk["score"],
        risk_level=risk["level"],
        risk_source=risk["source"],
        **record["response"],
    )
    return {key: safe_cell(row[key]) for key in COLUMNS}


def write_csv(report: Report, path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=COLUMNS,
            delimiter=";",
            lineterminator="\n",
            quoting=csv.QUOTE_ALL,
        )
        writer.writeheader()
        writer.writerows(csv_row(record) for record in report.threats)
