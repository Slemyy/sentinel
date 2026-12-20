from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from math import ceil

from matplotlib.axes import Axes
from matplotlib.ticker import MaxNLocator

from sentinel.reporting.charts import style
from sentinel.reporting.model import Report

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
STEPS = (1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080, 43200)


def intervals(report: Report) -> tuple[int, list[tuple[datetime, Counter]]]:
    """Считаем начало каждого эпизода ровно один раз, сохраняя пустые интервалы."""
    if not report.threats:
        return 1, []
    starts = [
        (
            (style.timestamp(t["start"]) - EPOCH) // timedelta(minutes=1),
            t["risk"]["level"],
        )
        for t in report.threats
    ]
    first = min(starts)[0]
    last = max(starts)[0]
    target = ceil((last - first + 1) / 14)
    step = next((x for x in STEPS if x >= target), ceil(target / 1440) * 1440)
    offset = first // step
    counts = [Counter() for _ in range(last // step - offset + 1)]
    for minute, level in starts:
        counts[minute // step - offset][level] += 1
    return step, [
        (EPOCH + timedelta(minutes=(offset + i) * step), c)
        for i, c in enumerate(counts)
    ]


def draw(ax: Axes, report: Report, compact: bool = False) -> None:
    step, bins = intervals(report)
    duration = f"{step} мин"
    if step % 1440 == 0:
        duration = f"{step // 1440} дн."
    elif step % 60 == 0:
        duration = f"{step // 60} ч"
    style.heading(
        ax,
        "Динамика обнаружения угроз",
        f"Число начавшихся эпизодов за {duration}   ·   Начало интервала в UTC",
        compact,
    )
    if not bins:
        style.empty(ax)
        return
    plot = ax.inset_axes((0.082, 0.235, 0.87, 0.5))
    plot.spines[:].set_visible(False)
    plot.set_axisbelow(True)
    plot.grid(axis="y", color=style.GRID)
    plot.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
    totals = [0] * len(bins)
    for level in reversed(style.COLORS):
        values = [counts[level] for _, counts in bins]
        plot.bar(
            range(len(bins)),
            values,
            width=min(0.72, 0.18 * len(bins)),
            bottom=totals,
            color=style.COLORS[level],
        )
        totals = [a + b for a, b in zip(totals, values)]
    for index, total in enumerate(totals):
        if total:
            plot.annotate(
                str(total),
                (index, total),
                xytext=(0, 5),
                textcoords="offset points",
                ha="center",
                color=style.INK,
                fontweight="bold",
                fontsize=12,
            )
    plot.set_xlim(-0.65, len(bins) - 0.35)
    plot.set_ylim(0, max(totals) * 1.17)
    fmt = "%H:%M"
    if bins[0][0].date() != bins[-1][0].date():
        fmt = "%d.%m\n%H:%M" if step < 1440 else "%d.%m\n%Y"
    plot.set_xticks(range(len(bins)), [time.strftime(fmt) for time, _ in bins])
    plot.tick_params(colors=style.MUTED, labelsize=10, length=0, pad=9)
    style.legend(ax)
