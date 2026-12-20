from matplotlib.axes import Axes
from matplotlib.ticker import MaxNLocator

from sentinel.reporting.charts import style
from sentinel.reporting.model import Report


def draw(ax: Axes, report: Report, compact: bool = False) -> None:
    counts = report.summary.get("by_risk_level", {})
    values = [counts.get(key, 0) for key in style.COLORS]
    style.heading(
        ax,
        "Угрозы по уровню риска",
        "Количество эпизодов"
        if compact
        else "Высота столбца показывает число обнаруженных эпизодов",
        compact,
    )
    if not sum(values):
        style.empty(ax)
        return
    plot = ax.inset_axes((0.105, 0.18, 0.85, 0.52 if compact else 0.55))
    plot.set_axisbelow(True)
    plot.grid(axis="y", color=style.GRID)
    plot.spines[:].set_visible(False)
    plot.yaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
    plot.set_ylim(0, max(values) * 1.25)
    plot.set_xlim(-0.5, 3.5)
    bars = plot.bar(range(4), values, width=0.56, color=list(style.COLORS.values()))
    plot.set_xticks(range(4), list(style.LABELS.values()))
    plot.tick_params(
        length=0, pad=10, labelsize=10 if compact else 13, colors=style.MUTED
    )
    plot.bar_label(
        bars,
        padding=4,
        fontsize=12 if compact else 16,
        color=style.INK,
        fontweight="bold",
        fmt="%.0f",
    )
