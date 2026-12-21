from __future__ import annotations

from dataclasses import replace

from sentinel.analysis.detection.model import Threat
from sentinel.config import RISK_LEVELS, Settings
from sentinel.response.actions import Response, respond
from sentinel.response.delivery import notify
from sentinel.response.history import fingerprint


class Reactions:
    """Сохраняет результат доставки при уточнении одного эпизода."""

    def __init__(
        self, settings: Settings, *, telegram: bool, preview: bool, force: bool
    ):
        self.settings = settings
        self.telegram = telegram
        self.preview = preview
        self.force = force
        self.items: dict[str, Response] = {}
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
            item = respond(threat, self.settings)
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
