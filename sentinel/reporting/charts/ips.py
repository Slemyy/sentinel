from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address
from textwrap import fill

from matplotlib.axes import Axes

from sentinel.reporting.charts import style
from sentinel.reporting.model import Report


def top_ips(report: Report) -> list[tuple[str, Counter, float]]:
    """Учитываем только известные адреса источников, по одному на эпизод."""
    counts = defaultdict(Counter)
    peaks = {}
    for threat in report.threats:
        ip = threat["src_ip"]
        if ip:
            risk = threat["risk"]
            counts[ip][risk["level"]] += 1
            peaks[ip] = max(peaks.get(ip, 0), risk["score"])

    def order(ip):
        address = ip_address(ip)
        return (-sum(counts[ip].values()), -peaks[ip], address.version, int(address))

    return [(ip, counts[ip], peaks[ip]) for ip in sorted(counts, key=order)[:5]]


def draw(ax: Axes, report: Report, compact: bool = False) -> None:
    rows = top_ips(report)
    style.heading(
        ax,
        "Топ-5 IP-адресов источников",
        "При равенстве выше адрес с большим риском"
        if compact
        else "Адреса упорядочены по числу угроз, затем по максимальной оценке риска",
        compact,
    )
    if not rows:
        style.empty(ax, "Нет угроз с известным IP источника")
        return
    maximum = sum(rows[0][1].values())
    size = 10 if compact else 13
    for x, title in [(0.8, "Угроз"), (0.95, "Пик риска")]:
        style.label(
            ax,
            x,
            0.77 if compact else 0.705,
            title,
            size - 1,
            style.MUTED,
            align="right",
        )
    for i, (ip, counts, peak) in enumerate(rows):
        y = (
            0.635 - (i + 0.5) * 0.49 / len(rows)
            if not compact
            else 0.70 - (i + 0.5) * 0.63 / len(rows)
        )
        style.label(ax, 0.045, y, fill(ip, 20), size - 1 if len(ip) > 15 else size)
        style.stack(ax, counts, maximum, 0.28, y, 0.43, 0.074, compact)
        style.label(ax, 0.8, y, sum(counts.values()), size, style.INK, True, "right")
        style.label(ax, 0.95, y, style.number(peak), size, style.INK, True, "right")
    if not compact:
        style.legend(ax)
