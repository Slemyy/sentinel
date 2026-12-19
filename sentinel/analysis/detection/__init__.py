"""Обнаружение потенциальных угроз в событиях Suricata."""

from __future__ import annotations

import pandas as pd

from sentinel.analysis.detection.alerts import detect_alerts
from sentinel.analysis.detection.dns import detect_dns
from sentinel.analysis.detection.model import Threat
from sentinel.analysis.detection.reputation import detect_reputation
from sentinel.config import Settings


def detect_threats(events: pd.DataFrame, settings: Settings) -> list[Threat]:
    """Применяет правила к исходным или дополненным событиям."""
    threats = detect_dns(events, settings)
    threats.extend(detect_alerts(events, settings))
    threats.extend(detect_reputation(events, settings))
    return sorted(threats, key=lambda item: item.start)
