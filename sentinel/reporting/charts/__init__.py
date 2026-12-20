"""Построение PNG из готового отчёта без повторных запросов к источникам."""

from pathlib import Path

from sentinel.reporting.charts import (
    dashboard,
    ips,
    risk,
    style,
    timeline,
    types,
    vulnerabilities,
)
from sentinel.reporting.model import Report

CHARTS = {
    "risk_levels.png": risk.draw,
    "top_ips.png": ips.draw,
    "threat_types.png": types.draw,
    "cvss_scores.png": vulnerabilities.draw,
    "timeline.png": timeline.draw,
}


def write_charts(report: Report, directory: Path) -> None:
    for name, draw in CHARTS.items():
        style.save_chart(report, directory / name, draw)
    dashboard.draw(report, directory / "dashboard.png")
