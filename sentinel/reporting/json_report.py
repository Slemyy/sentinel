import json
from dataclasses import asdict
from pathlib import Path

from sentinel.reporting.model import Report


def write_json(report: Report, path: Path) -> None:
    """Сохраняет отчёт в UTF-8. Неизвестные значения представлены как null."""
    text = json.dumps(asdict(report), ensure_ascii=False, indent=2, allow_nan=False)
    path.write_text(text + "\n", encoding="utf-8")
