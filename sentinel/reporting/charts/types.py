from __future__ import annotations

from collections import Counter, defaultdict

from matplotlib.axes import Axes

from sentinel.reporting.charts import style
from sentinel.reporting.model import Report

NAMES = {
    "suricata_alert": "Правила Suricata",
    "dns_anomaly": "Аномалии DNS",
    "ip_reputation": "Репутация IP",
    "domain_reputation": "Репутация доменов",
    "sha256_reputation": "Репутация файлов",
}


def groups(report: Report) -> list[tuple[str, Counter]]:
    counts = defaultdict(Counter)
    for threat in report.threats:
        counts[threat["type"]][threat["risk"]["level"]] += 1
    return sorted(counts.items(), key=lambda row: (-sum(row[1].values()), row[0]))


def draw(ax: Axes, report: Report, compact: bool = False) -> None:
    style.heading(
        ax, "Типы обнаружений", "Цвет сегмента показывает уровень риска", compact
    )
    rows = groups(report)
    if not rows:
        style.empty(ax)
        return
    maximum = sum(rows[0][1].values())
    size = 11 if compact else 13
    step = 0.57 / len(rows)
    for i, (kind, counts) in enumerate(rows):
        y = (0.68 if compact else 0.73) - (i + 0.5) * step
        if len(rows) <= 3:
            style.label(ax, 0.045, y + 0.065, NAMES[kind], size, style.INK, True)
            style.stack(
                ax,
                counts,
                maximum,
                0.045,
                y - 0.048,
                0.91,
                min(0.1, step * 0.42),
                compact,
            )
            total_y = y + 0.065
        else:
            style.label(ax, 0.045, y, NAMES[kind], size)
            style.stack(ax, counts, maximum, 0.33, y, 0.54, 0.073, compact)
            total_y = y
        style.label(
            ax, 0.955, total_y, sum(counts.values()), size, style.INK, True, "right"
        )
    if not compact:
        style.legend(ax)
