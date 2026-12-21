from __future__ import annotations

from dataclasses import replace

from sentinel.analysis.detection.model import Threat
from sentinel.config import RISK_LEVELS, Settings
from sentinel.response.actions import Response, decide
from sentinel.response.cards import log_threat
from sentinel.response.delivery import notify
from sentinel.response.history import fingerprint


class Reactions:
    """Сохраняет результат доставки при уточнении одного эпизода."""

    def __init__(
        self,
        settings: Settings,
        *,
        telegram: bool,
        preview: bool,
        force: bool,
        baseline: dict[str, Threat] | None = None,
    ):
        self.settings = settings
        self.telegram = telegram
        self.preview = preview
        self.force = force
        self.items: dict[str, Response] = {}
        self.baseline = baseline or {}
        self.parts = 0

    def update(self, threats: list[Threat]):
        current = {}
        pending = []
        for threat in threats:
            key = fingerprint(threat)
            previous = self.items.get(key)
            if previous and previous.threat.risk_level == threat.risk_level:
                previous.threat = threat
                current[key] = previous
                continue
            item = decide(threat, self.settings)
            before = previous.threat if previous else self.baseline.get(key)
            if not before or before.risk_level != threat.risk_level:
                log_threat(item, self.settings, before)
            current[key] = item
            if previous and RISK_LEVELS.index(
                previous.threat.risk_level or ""
            ) > RISK_LEVELS.index(threat.risk_level or ""):
                item.notification = previous.notification
            elif item.notify:
                pending.append(item)
        self.items = current
        if not pending or not (self.telegram or self.preview):
            return
        notify(pending, self.settings, self.preview, self.force)
        # Номера частей в отчёте уникальны для всех сводок периода.
        count = 0
        for item in pending:
            part = item.notification.message_part
            if part:
                count = max(count, part)
                item.notification = replace(
                    item.notification, message_part=self.parts + part
                )
        self.parts += count
