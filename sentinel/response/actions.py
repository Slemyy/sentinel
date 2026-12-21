from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime

from sentinel.analysis.detection.model import Threat
from sentinel.config import RISK_LEVELS, Settings

logger = logging.getLogger(__name__)

PRIORITIES = {
    "low": logging.INFO,
    "medium": logging.WARNING,
    "high": logging.WARNING,
    "critical": logging.CRITICAL,
}
ACTIONS = {
    "dns_anomaly": "ограничение DNS-запросов",
    "suricata_alert": "ограничение соединения",
    "ip_reputation": "блокировка IP",
    "domain_reputation": "блокировка домена",
    "sha256_reputation": "карантин файла",
}


@dataclass(frozen=True)
class NotificationResult:
    status: str
    message_part: int | None = None
    sent_at: datetime | None = None
    error_code: int | None = None


@dataclass
class Response:
    threat: Threat
    notify: bool
    simulation: str | None
    notification: NotificationResult = field(init=False)

    def __post_init__(self):
        self.notification = NotificationResult(
            "disabled" if self.notify else "not_required"
        )


def decide(threat: Threat, settings: Settings) -> Response:
    """Регистрирует решение без изменения сети и файлов."""
    level = threat.risk_level
    if not level or threat.risk_score is None:
        raise ValueError("Сначала рассчитайте риск")
    rank = RISK_LEVELS.index(level)
    notify = rank >= RISK_LEVELS.index(settings.notify_min_level)
    simulation = (
        ACTIONS[threat.kind]
        if rank >= RISK_LEVELS.index(settings.block_min_level)
        else None
    )
    return Response(threat, notify, simulation)


def respond(threat: Threat, settings: Settings) -> Response:
    item = decide(threat, settings)
    level = threat.risk_level
    assert level is not None
    simulation = item.simulation
    target = " ".join(threat.subject.split())
    if threat.kind == "suricata_alert":
        target += f" | {threat.src_ip} → {threat.dest_ip}"
    logger.log(
        PRIORITIES[level],
        "%s | %.1f | %s%s",
        level,
        threat.risk_score,
        target,
        f" | [ИМИТАЦИЯ] {simulation}" if simulation else "",
    )
    return item
