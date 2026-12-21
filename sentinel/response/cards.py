from __future__ import annotations

import logging
from datetime import timezone

from sentinel.analysis.detection.model import Threat
from sentinel.config import Settings
from sentinel.response.actions import PRIORITIES, Response

logger = logging.getLogger(__name__)
LEVELS = {
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический",
}
KINDS = {
    "dns_anomaly": "Аномалия DNS",
    "suricata_alert": "Правило Suricata",
    "ip_reputation": "Репутация IP",
    "domain_reputation": "Репутация домена",
    "sha256_reputation": "Репутация файла",
}


def clean(text: str) -> str:
    return " ".join(text.split())[:160]


def facts(threat: Threat, settings: Settings) -> list[str]:
    m = threat.metrics
    subject = clean(threat.subject)
    if threat.kind == "dns_anomaly":
        lines = [f"Источник {subject} · окно {m['window_seconds']} с"]
        if "dns_frequency" in threat.reasons:
            lines.append(
                f"Запросов {m['peak_requests']} при пороге {settings.dns_threshold}"
            )
        if m["subdomains"]:
            parent, count = max(m["subdomains"].items(), key=lambda pair: pair[1])
            lines.append(
                f"{clean(parent)} · уникальных поддоменов {count} при пороге {settings.dns_subdomain_threshold}"
            )
        return lines
    if threat.kind != "suricata_alert":
        return [
            subject,
            f"VirusTotal · вредоносных вердиктов {m.get('malicious', '—')} · подозрительных {m.get('suspicious', '—')}",
        ]

    lines = [f"{subject} · {threat.src_ip} → {threat.dest_ip}"]
    source = threat.risk_source
    reports = m["vulners"]
    if source and source in reports:
        report = reports[source]
        details = [source]
        if report.get("cvss") is not None:
            details.append(f"CVSS {report['cvss']:g}")
        if report.get("epss") is not None:
            details.append(f"EPSS {report['epss']:.3%}")
        if report.get("kev_status") == "confirmed":
            details.append("в каталоге CISA KEV")
        lines.append(" · ".join(details))
    else:
        if m["severity"] is not None:
            lines.append(f"Приоритет сигнатуры {m['severity']}")
        if reports:
            lines.append("Связанные CVE · " + ", ".join(reports))
    if (m["signature_peak"] or 0) > 1:
        lines.append(
            f"Срабатываний за {settings.alert_window_seconds} с — {m['signature_peak']}"
        )
    return lines


def log_threat(item: Response, settings: Settings, previous: Threat | None = None):
    t = item.threat
    level = t.risk_level
    assert level and t.risk_score is not None
    moment = t.start.astimezone(timezone.utc).strftime("%d.%m %H:%M:%S UTC")
    label, tone = "УГРОЗА", level
    if previous and previous.risk_level and previous.risk_score is not None:
        label = "РИСК ВЫРОС" if t.risk_score > previous.risk_score else "РИСК СНИЗИЛСЯ"
        tone = "change"
        score = f"{LEVELS[previous.risk_level]} {previous.risk_score:g} → {LEVELS[level]} {t.risk_score:g}/100"
    else:
        score = f"{LEVELS[level]} риск {t.risk_score:g}/100"
    lines = [f"{score} · {KINDS[t.kind]} · {moment}"]
    lines.extend(facts(t, settings))
    if item.simulation:
        lines.append(f"Имитация · {item.simulation}")
    logger.log(
        PRIORITIES[level],
        "\n          ".join(lines),
        extra={"label": label, "tone": tone},
    )
