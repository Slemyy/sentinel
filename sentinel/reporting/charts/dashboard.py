from pathlib import Path

import seaborn as sns
from matplotlib.axes import Axes

from sentinel.reporting.charts import ips, risk, style, types, vulnerabilities
from sentinel.reporting.model import Report


def indicators(ax: Axes, report: Report) -> None:
    levels = report.summary.get("by_risk_level", {})
    maximum = report.summary.get("max_risk_score")
    suricata = report.sources.get("suricata", {})
    values = [
        ("Событий обработано", suricata.get("processed_events", 0)),
        ("Угроз обнаружено", len(report.threats)),
        (
            "Высокий и критический риск",
            levels.get("critical", 0) + levels.get("high", 0),
        ),
        (
            "Максимальный риск",
            f"{style.number(maximum)} / 100" if maximum is not None else "—",
        ),
    ]
    for i, (name, value) in enumerate(values):
        x = i / len(values)
        if i:
            ax.plot([x, x], [0.2, 0.8], transform=ax.transAxes, color=style.GRID, lw=1)
        style.label(ax, x + 0.022, 0.72, name, 12, style.MUTED)
        style.label(ax, x + 0.022, 0.34, value, 26, style.INK, True)


def draw(report: Report, path: Path) -> None:
    with sns.axes_style("white"):
        fig = style.frame(report, "Обзор угроз", dashboard=True)
        try:
            indicators(style.card(fig, 0.025, 0.756, 0.95, 0.122), report)
            risk.draw(style.card(fig, 0.025, 0.406, 0.425, 0.328), report, True)
            ips.draw(style.card(fig, 0.464, 0.406, 0.511, 0.328), report, True)
            types.draw(style.card(fig, 0.025, 0.064, 0.425, 0.32), report, True)
            vulnerabilities.draw(
                style.card(fig, 0.464, 0.064, 0.511, 0.32), report, True
            )
            fig.savefig(str(path), format="png", dpi=style.DPI)
        finally:
            fig.clear()
