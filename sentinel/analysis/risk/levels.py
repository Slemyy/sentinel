from __future__ import annotations

import json
from math import isclose
from pathlib import Path

from sentinel.config import Settings

FACTORS = {
    "dns": {"frequency", "subdomains", "recurrence"},
    "reputation": {"malicious", "suspicious"},
    "vulnerability": {"cvss", "epss", "kev", "frequency"},
    "alert": {"severity", "frequency"},
}


def load_weights(path: Path) -> dict[str, dict[str, float]]:
    """Проверяет состав и сумму весов до обращения к внешним источникам."""
    try:
        weights = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"Не удалось прочитать файл весов {path}") from error
    if not isinstance(weights, dict) or set(weights) != set(FACTORS):
        raise ValueError("Неверный набор групп в файле весов")
    for group, keys in FACTORS.items():
        values = weights[group]
        if not isinstance(values, dict) or set(values) != keys:
            raise ValueError(f"Неверный набор факторов в группе {group}")
        if any(
            isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 100
            for v in values.values()
        ):
            raise ValueError(f"Веса группы {group} должны быть числами от 0 до 100")
        if not isclose(sum(values.values()), 100):
            raise ValueError(f"Сумма весов группы {group} должна быть равна 100")
    return weights


def risk_level(score: float, settings: Settings) -> str:
    if score >= settings.risk_critical_threshold:
        return "critical"
    if score >= settings.risk_high_threshold:
        return "high"
    if score >= settings.risk_medium_threshold:
        return "medium"
    return "low"
