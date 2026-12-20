from __future__ import annotations

from sentinel.config import Settings


def reputation_factors(
    metrics: dict, settings: Settings, weights: dict
) -> dict[str, float]:
    """Учитывает только доступные вердикты VirusTotal."""
    limits = {
        "malicious": settings.vt_malicious_saturation,
        "suspicious": settings.vt_suspicious_saturation,
    }
    return {
        name: weights[name] * min(metrics[name] / limit, 1)
        for name, limit in limits.items()
        if metrics.get(name) is not None
    }
