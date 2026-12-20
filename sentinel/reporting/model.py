from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sentinel.analysis.detection.model import Threat
from sentinel.reporting.summary import response_summary, threat_summary
from sentinel.response.actions import Response
from sentinel.response.history import fingerprint

SIMULATIONS = {
    "dns_anomaly": "limit_dns",
    "suricata_alert": "restrict_connection",
    "ip_reputation": "block_ip",
    "domain_reputation": "block_domain",
    "sha256_reputation": "quarantine_file",
}


@dataclass(frozen=True)
class Report:
    metadata: dict
    sources: dict
    summary: dict
    response: dict
    threats: list[dict]


def utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def metrics_for(threat: Threat) -> dict:
    data = threat.metrics
    if threat.kind == "dns_anomaly":
        return {
            "window_seconds": data["window_seconds"],
            "peak_requests": data["peak_requests"],
            "unique_subdomains": max(data["dns_windows"].values(), default=0),
            "subdomains": data["subdomains"],
            "episodes": data["episodes"],
        }
    if threat.kind == "suricata_alert":
        # В отчёте остаются только показатели CVE, без служебных полей кеша.
        fields = ("status", "cvss", "epss", "epss_date", "kev_status")
        return {
            "signature_id": data["signature_id"],
            "severity": data["severity"],
            "signature_peak": data["signature_peak"],
            "vulnerabilities": {
                cve: {
                    **{key: report.get(key) for key in fields},
                    "peak": data["cve_peaks"].get(cve),
                    "reasons": data["cve_reasons"].get(cve, []),
                }
                for cve, report in data["vulners"].items()
            },
        }
    return {key: data.get(key) for key in ("malicious", "suspicious")}


def threat_record(item: Response, index: int) -> dict:
    t = item.threat
    n = item.notification
    action = SIMULATIONS[t.kind] if item.simulation else "log"
    return {
        "id": f"THR-{index:04d}",
        "fingerprint": fingerprint(t),
        "type": t.kind,
        "subject": t.subject,
        "start": utc(t.start),
        "end": utc(t.end),
        "event_count": t.event_count,
        "src_ip": t.src_ip,
        "dest_ip": t.dest_ip,
        "reasons": t.reasons,
        "metrics": metrics_for(t),
        "risk": {
            "score": t.risk_score,
            "level": t.risk_level,
            "source": t.risk_source,
            "factors": {key: round(value, 10) for key, value in t.risk_factors.items()},
            "missing_factors": t.missing_factors,
        },
        "response": {
            "action": action,
            "simulated": bool(item.simulation),
            "telegram_status": n.status,
            "message_part": n.message_part,
            "sent_at": utc(n.sent_at) if n.sent_at else None,
            "error_code": n.error_code,
        },
    }


def build_report(
    items: list[Response],
    sources: dict,
    *,
    log: Path,
    duration: float,
    offline: bool,
    domains: bool,
    hashes: bool,
    telegram: bool,
    preview: bool,
    cvss_threshold: float | None = None,
) -> Report:
    ordered = sorted(
        items,
        key=lambda r: (
            -(r.threat.risk_score or 0),
            r.threat.start,
            fingerprint(r.threat),
        ),
    )
    metadata = {
        "schema_version": "1.0",
        "generated_at": utc(datetime.now(timezone.utc)),
        "duration_seconds": round(duration, 3),
        "log_file": log.name,
        "offline": offline,
        "cvss_threshold": cvss_threshold,
        "domains_enabled": domains,
        "hashes_enabled": hashes,
        "telegram_enabled": telegram,
        "preview": preview,
    }
    return Report(
        metadata,
        sources,
        threat_summary(items),
        response_summary(items),
        [threat_record(item, i) for i, item in enumerate(ordered, 1)],
    )
