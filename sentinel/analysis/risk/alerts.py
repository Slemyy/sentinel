from __future__ import annotations

from sentinel.config import Settings


def alert_factors(metrics: dict, settings: Settings, weights: dict) -> dict[str, float]:
    """При стандартном весе приоритеты дают 60, 40, 20 или 10 баллов."""
    severity = metrics.get("severity")
    fraction = {1: 1, 2: 2 / 3, 3: 1 / 3}.get(severity or 0, 1 / 6)
    factors = {"severity": weights["severity"] * fraction}
    peak = metrics.get("signature_peak")
    if peak is not None:
        factors["frequency"] = weights["frequency"] * min(
            (peak - 1) / (settings.alert_repeat_saturation - 1), 1
        )
    return factors


def cve_factors(report: dict, peak: int, weights: dict) -> dict[str, float]:
    """Считает баллы одной CVE без подстановки данных соседних записей."""
    factors = {"frequency": weights["frequency"] * min((peak - 1) / 4, 1)}
    if report.get("cvss") is not None:
        factors["cvss"] = weights["cvss"] * report["cvss"] / 10
    if report.get("epss") is not None:
        factors["epss"] = weights["epss"] * report["epss"]
    if report.get("kev_status") == "confirmed":
        factors["kev"] = weights["kev"]
    return factors
