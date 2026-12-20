from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from html import escape

from sentinel.config import RISK_LEVELS
from sentinel.response.actions import Response

HEADINGS = {
    "critical": ("🔴", "Критический риск"),
    "high": ("🟠", "Высокий риск"),
    "medium": ("🟡", "Средний риск"),
    "low": ("🟢", "Низкий риск"),
}
OBJECTS = {
    "ip_reputation": "IP",
    "domain_reputation": "Домен",
    "sha256_reputation": "SHA-256",
}


@dataclass
class Message:
    text: str
    items: list[Response]


def safe(value: object, size: int = 64) -> str:
    text = " ".join(str(value).split())
    return escape(text if len(text) <= size else text[: size - 1] + "…", quote=False)


def describe(item: Response) -> str:
    threat = item.threat
    metrics = threat.metrics
    score = f"{threat.risk_score:g}".replace(".", ",")
    moment = threat.start.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M:%S")
    lines = []
    if threat.kind == "suricata_alert":
        source = threat.risk_source
        reports = metrics.get("vulners", {})
        title = safe(source if source in reports else threat.subject, 48)
        lines.append(f"<code>{safe(threat.src_ip)} → {safe(threat.dest_ip)}</code>")
        if source in reports:
            report = reports[source]
            facts = []
            if report.get("cvss") is not None:
                facts.append(f"CVSS {report['cvss']:g}")
            if report.get("epss") is not None:
                epss = report["epss"]
                percent = f"{epss:.2%}".replace(".", ",")
                if 0.9999 < epss < 1:
                    percent = "&gt;99,99%"
                elif 0 < epss < 0.0001:
                    percent = "&lt;0,01%"
                facts.append(f"EPSS {percent}")
            if report.get("kev_status") == "confirmed":
                facts.append("В списке CISA KEV")
            if facts:
                lines.append(" · ".join(facts))
        elif reports:
            title = safe(", ".join(reports), 48)
            lines.append(f"Правило Suricata · {safe(threat.subject, 48)}")
    elif threat.kind == "dns_anomaly":
        title = "Аномалия DNS"
        lines.append(
            f"<code>{safe(threat.subject)}</code> · запросов за {metrics['window_seconds']} с — {metrics['peak_requests']}"
        )
        if metrics["subdomains"]:
            parent, count = max(metrics["subdomains"].items(), key=lambda pair: pair[1])
            lines.append(f"Поддоменов у {safe(parent, 40)} — {count}")
    else:
        title = OBJECTS[threat.kind] + " · VirusTotal"
        lines.append(f"<code>{safe(threat.subject)}</code>")
        malicious = metrics.get("malicious")
        suspicious = metrics.get("suspicious")
        lines.append(
            f"Вредоносных вердиктов — {malicious if malicious is not None else 'нет данных'}, подозрительных — {suspicious if suspicious is not None else 'нет данных'}"
        )
    if threat.event_count > 1 and threat.kind != "dns_anomaly":
        lines.append(f"Событий в журнале — {threat.event_count}")
    if item.simulation:
        lines.append(f"<i>Имитация · {item.simulation}</i>")
    return "\n".join([f"<b>{title}</b> · {score}/100", f"<i>{moment} UTC</i>", *lines])


def messages(
    items: list[Response], limit: int, icons: dict[str, str] | None = None
) -> list[Message]:
    """Делит сводку только между карточками. В каждой части сохраняет её события."""
    icons = icons or {}
    pending = sorted(
        (r for r in items if r.notify),
        key=lambda r: r.threat.risk_score or 0,
        reverse=True,
    )
    if not pending:
        return []
    header = f"{icons.get('header', '🛡️')} <b>Sentinel · Сводка угроз</b>\nСобытий для проверки — {len(pending)}"
    parts = []
    # Оставляем место для номера части до разбиения.
    budget = limit - 2 * len(str(len(pending))) - 5
    current = Message(header, [])
    for level in reversed(RISK_LEVELS):
        group = [r for r in pending if r.threat.risk_level == level]
        emoji, label = HEADINGS[level]
        heading = f"{icons.get(level, emoji)} <b>{label}</b> · {len(group)}"
        for index, item in enumerate(group):
            card = describe(item)
            section = "\n\n" + (heading + "\n\n" if not index else "") + card
            if len(current.text + section) > budget and current.items:
                parts.append(current)
                current = Message(header, [])
                section = "\n\n" + heading + "\n\n" + card
            if len(current.text + section) > budget:
                raise ValueError(
                    "Не удалось уместить уведомление в TELEGRAM_MESSAGE_LIMIT"
                )
            current.text += section
            current.items.append(item)
    if current.items:
        parts.append(current)
    if len(parts) > 1:
        for index, part in enumerate(parts, 1):
            part.text = part.text.replace("</b>", f"</b> · {index}/{len(parts)}", 1)
    return parts
