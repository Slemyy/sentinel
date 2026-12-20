from __future__ import annotations

from matplotlib.axes import Axes
from matplotlib.patches import Rectangle

from sentinel.reporting.charts import style
from sentinel.reporting.model import Report


def vulnerabilities(report: Report) -> list[tuple[str, dict]]:
    records = {}
    for threat in report.threats:
        for cve, info in threat["metrics"].get("vulnerabilities", {}).items():
            if cve not in records or records[cve].get("cvss") is None:
                records[cve] = info

    def order(row):
        score = row[1].get("cvss")
        return (-(score if score is not None else -1), row[0])

    return sorted(records.items(), key=order)


def percent(value: float | None) -> str:
    if value is None:
        return "—"
    if 0 < value < 0.00001:
        return "<0,001%"
    if 0.99999 < value < 1:
        return ">99,999%"
    return f"{value:.3%}".replace(".", ",")


def draw(ax: Axes, report: Report, compact: bool = False) -> None:
    records = vulnerabilities(report)
    limit = 5 if compact else 10
    note = f"Показано {min(len(records), limit)} из {len(records)} уникальных CVE"
    if not compact:
        note += "   ·   Сначала наибольшая оценка CVSS"
    style.heading(ax, "Уязвимости в обнаруженных угрозах", note, compact)
    if not records:
        style.empty(ax, "В обнаруженных угрозах нет CVE")
        return
    if compact and all(info.get("cvss") is None for _, info in records):
        style.empty(ax, "Оценки CVSS недоступны")
        return
    rows = records[:limit]
    size = 10 if compact else 12
    right = 0.955 if compact else 0.64
    style.label(
        ax,
        right,
        0.77 if compact else 0.716,
        "CVSS / 10",
        size,
        style.MUTED,
        align="right",
    )
    if not compact:
        for x, title in [(0.8, "EPSS"), (0.955, "CISA KEV")]:
            style.label(ax, x, 0.716, title, size, style.MUTED, align="right")
    step = (0.61 if compact else 0.56) / len(rows)
    for i, (cve, info) in enumerate(rows):
        y = (0.69 if compact else 0.665) - (i + 0.5) * step
        score = info.get("cvss")
        style.label(ax, 0.045, y, cve, min(size, 155 / len(cve)))
        if score is not None:
            x = 0.31 if compact else 0.25
            height = min(0.046, step * 0.46)
            for ratio, color in [(1, style.GRID), (score / 10, style.BLUE)]:
                ax.add_patch(
                    Rectangle(
                        (x, y - height / 2),
                        (right - x - 0.09) * ratio,
                        height,
                        transform=ax.transAxes,
                        color=color,
                        lw=0,
                    )
                )
        style.label(
            ax,
            right,
            y,
            "—" if score is None else f"{score:.1f}".replace(".", ","),
            size,
            style.INK,
            True,
            "right",
        )
        if not compact:
            style.label(ax, 0.8, y, percent(info.get("epss")), size, align="right")
            kev = {"confirmed": "Да", "not_returned": "Нет записи"}.get(
                info.get("kev_status") or "", "—"
            )
            style.label(ax, 0.955, y, kev, size, align="right")
    if not compact:
        style.label(
            ax,
            0.045,
            0.06,
            "Прочерк означает, что источник не предоставил данные",
            10,
            style.MUTED,
        )
