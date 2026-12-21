from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Callable

import seaborn as sns
from matplotlib.axes import Axes
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.patches import FancyBboxPatch, Rectangle

from sentinel.reporting.model import Report

INK = "#16273F"
MUTED = "#52677F"
GRID = "#E5EBF3"
BLUE = "#3569CB"
BG = "#F2F5F9"
COLORS = {
    "critical": "#D84257",
    "high": "#EF842A",
    "medium": "#E9BD36",
    "low": "#159578",
}
LABELS = {
    "critical": "Критический",
    "high": "Высокий",
    "medium": "Средний",
    "low": "Низкий",
}
DPI = 150


def number(value: float | None) -> str:
    return "—" if value is None else f"{value:g}".replace(".", ",")


def timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def period(report: Report) -> str:
    if report.sources.get("suricata", {}).get("status") == "error":
        return "Ошибка чтения журнала"
    if not report.threats:
        return "Нет обнаруженных угроз"
    first = min(timestamp(t["start"]) for t in report.threats)
    last = max(timestamp(t["end"]) for t in report.threats)
    end_format = "%H:%M" if first.date() == last.date() else "%d.%m.%Y %H:%M"
    return f"{first:%d.%m.%Y   %H:%M} – {last.strftime(end_format)} UTC"


def label(
    ax: Axes,
    x: float,
    y: float,
    text: object,
    size: float = 12,
    color: str = INK,
    bold: bool = False,
    align: str = "left",
) -> None:
    ax.text(
        x,
        y,
        str(text),
        transform=ax.transAxes,
        ha=align,
        va="center",
        fontsize=size,
        color=color,
        fontfamily="DejaVu Sans",
        fontweight="bold" if bold else "normal",
        parse_math=False,
    )


def card(fig: Figure, left: float, bottom: float, width: float, height: float) -> Axes:
    ax = fig.add_axes((left, bottom, width, height))
    ax.set_axis_off()
    ax.add_patch(
        FancyBboxPatch(
            (0, 0),
            1,
            1,
            boxstyle="round,pad=0,rounding_size=0.018",
            transform=ax.transAxes,
            facecolor="white",
            edgecolor="none",
        )
    )
    return ax


def frame(report: Report, title: str, dashboard: bool = False) -> Figure:
    # Agg сохраняет PNG без графического интерфейса и открытых окон pyplot.
    fig = Figure(
        figsize=(16, 10) if dashboard else (12, 1100 / DPI), dpi=DPI, facecolor=BG
    )
    FigureCanvasAgg(fig)
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_axis_off()
    ax.add_patch(Rectangle((0, 0.9), 1, 0.1, color=INK))
    for i, h in enumerate((0.014, 0.024, 0.034)):
        ax.add_patch(Rectangle((0.031 + i * 0.007, 0.934), 0.004, h, color="#58DAC1"))
    label(ax, 0.062, 0.95, "SENTINEL", 16, "white", True)
    label(ax, 0.19 if dashboard else 0.235, 0.95, title, 16, "white", True)
    label(ax, 0.97, 0.95, period(report), 11, "#D6E4F6", align="right")
    name = " ".join(report.metadata.get("log_file", "").split())
    label(ax, 0.03, 0.033, f"Журнал  /  {name[:42]}", 10, MUTED)
    statuses = {
        "ok": "API",
        "cached": "кеш",
        "disabled": "отключён",
        "partial": "частично",
        "error": "ошибка",
        "unused": "нет объектов",
        "no_data": "нет данных",
        "skipped": "пропущено",
    }
    sources = []
    for key, name in (("virustotal", "VirusTotal"), ("vulners", "Vulners")):
        status = report.sources.get(key, {}).get("status", "unused")
        sources.append(f"{name} · {statuses.get(status, status)}")
    label(ax, 0.97, 0.033, "     /     ".join(sources), 10, MUTED, align="right")
    return fig


def heading(ax: Axes, title: str, note: str, compact: bool) -> None:
    label(ax, 0.045, 0.88 if compact else 0.9, title, 15 if compact else 19, INK, True)
    label(ax, 0.045, 0.77 if compact else 0.813, note, 10 if compact else 12, MUTED)


def empty(ax: Axes, text: str = "Нет обнаруженных угроз") -> None:
    label(ax, 0.5, 0.43, text, 12, MUTED, align="center")


def legend(ax: Axes) -> None:
    for i, key in enumerate(COLORS):
        x = 0.055 + i * 0.235
        ax.add_patch(
            Rectangle(
                (x, 0.063), 0.014, 0.028, transform=ax.transAxes, color=COLORS[key]
            )
        )
        label(ax, x + 0.023, 0.077, LABELS[key], 11, MUTED)


def save_chart(
    report: Report, path: Path, draw: Callable[[Axes, Report, bool], None]
) -> None:
    with sns.axes_style("white", rc={"font.family": ["DejaVu Sans"]}):
        fig = frame(report, "Анализ угроз")
        try:
            draw(card(fig, 0.025, 0.07, 0.95, 0.8), report, False)
            fig.savefig(str(path), format="png", dpi=DPI)
        finally:
            fig.clear()


def stack(
    ax: Axes,
    counts: dict,
    maximum: int,
    x: float,
    y: float,
    width: float,
    height: float,
    compact: bool,
) -> None:
    """Рисует сегменты в едином масштабе для всех строк диаграммы."""
    for level, color in COLORS.items():
        value = counts.get(level, 0)
        if not value:
            continue
        length = width * value / maximum
        ax.add_patch(
            Rectangle(
                (x, y - height / 2),
                length,
                height,
                transform=ax.transAxes,
                color=color,
                lw=0,
            )
        )
        if length >= (0.019 if compact else 0.013) * (len(str(value)) + 1):
            ink = INK if level in ("medium", "high") else "white"
            label(
                ax, x + length / 2, y, value, 10 if compact else 13, ink, True, "center"
            )
        x += length
