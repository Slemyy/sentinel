from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from sentinel.analysis.detection.model import Threat
from sentinel.config import Settings


def dns_factors(
    threat: Threat, episodes: int, settings: Settings, weights: dict
) -> dict[str, float]:
    """Выбирает самое рискованное окно по совместному вкладу двух признаков."""

    def window_factors(pair: tuple[int, int]) -> dict[str, float]:
        requests, subdomains = pair
        return {
            "frequency": weights["frequency"]
            * min(requests / (2 * settings.dns_threshold), 1),
            "subdomains": weights["subdomains"]
            * min(subdomains / (2 * settings.dns_subdomain_threshold), 1),
        }

    windows = threat.metrics["dns_windows"]
    factors = max(
        map(window_factors, windows.items()), key=lambda item: sum(item.values())
    )
    factors["recurrence"] = weights["recurrence"] * min((episodes - 1) / 2, 1)
    return factors


def episode_counts(threats: list[Threat], seconds: int) -> list[int]:
    """Считает начала эпизодов одного IP в окне до текущего включительно."""
    history = defaultdict(deque)
    counts = []
    for threat in threats:
        times = history[threat.src_ip]
        while times and threat.start - times[0] >= timedelta(seconds=seconds):
            times.popleft()
        times.append(threat.start)
        counts.append(len(times))
    return counts
