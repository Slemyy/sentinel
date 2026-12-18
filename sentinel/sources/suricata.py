from __future__ import annotations

import json
import logging
import re
from ipaddress import ip_address
from pathlib import Path
from typing import TypedDict

import pandas as pd

from sentinel.cli import run
from sentinel.config import Settings

logger = logging.getLogger("sentinel.sources.suricata")
COLUMNS = [
    "timestamp",
    "event_type",
    "src_ip",
    "dest_ip",
    "domains",
    "signature",
    "cves",
]


class EventRow(TypedDict):
    """Строка таблицы событий, полученная из одного события Suricata."""

    timestamp: pd.Timestamp
    event_type: str
    src_ip: str
    dest_ip: str
    domains: list[str]
    signature: str | None
    cves: list[str]


def extract_cves(alert: dict) -> list[str]:
    """Приводит идентификаторы из метаданных сигнатуры к виду CVE-2021-44228."""
    metadata = alert.get("metadata") or {}
    if not isinstance(metadata, dict):
        return []
    values = metadata.get("cve", [])
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return []

    result: list[str] = []
    for value in values:
        cve = str(value).strip().upper().replace("_", "-")
        if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve) and cve not in result:
            result.append(cve)
    return result


def parse_event(event: dict) -> EventRow | None:
    """Отбирает DNS-запросы и срабатывания правил Suricata."""
    if not isinstance(event, dict):
        raise TypeError("ожидался объект JSON")
    kind = event["event_type"]
    if kind not in ("dns", "alert"):
        return None

    details = event[kind]
    if not isinstance(details, dict):
        raise TypeError("неверный формат события")

    domains: list[str] = []
    cves: list[str] = []
    signature = None
    if kind == "dns":
        # В EVE v2 имя хранится в самом dns, в v3 — в списке queries.
        if details["type"] not in ("query", "request"):
            return None
        queries = details.get("queries", [details])
        if not isinstance(queries, list) or not queries:
            raise ValueError("пустой или некорректный список DNS-запросов")
        domains = [query["rrname"] for query in queries]
    else:
        signature = details["signature"]
        cves = extract_cves(details)

    timestamp = pd.Timestamp(event["timestamp"])
    if pd.isna(timestamp) or timestamp.tzinfo is None:
        raise ValueError("ожидалось время с часовым поясом")

    return {
        "timestamp": timestamp.tz_convert("UTC"),
        "event_type": kind,
        "src_ip": str(ip_address(event["src_ip"])),
        "dest_ip": str(ip_address(event["dest_ip"])),
        "domains": domains,
        "signature": signature,
        "cves": cves,
    }


def load_events(path: Path) -> pd.DataFrame:
    """Читает EVE JSON построчно, сохраняя события до и после повреждённых строк."""
    rows = []
    try:
        # Декодируем строки отдельно, чтобы пережить ошибку кодировки.
        with path.open("rb") as stream:
            for number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    row = parse_event(json.loads(line))
                except (KeyError, TypeError, ValueError, OverflowError) as error:
                    logger.warning(
                        "%s, строка %d пропущена: %s",
                        path,
                        number,
                        type(error).__name__,
                    )
                    continue
                if row is not None:
                    rows.append(row)
    except OSError as error:
        logger.error("Не удалось прочитать %s: %s", path, error)

    return pd.DataFrame(rows, columns=COLUMNS)


def main(settings: Settings) -> None:
    events = load_events(settings.suricata_log_path)
    logger.info("DNS-запросы: %d", (events["event_type"] == "dns").sum())
    logger.info("Срабатывания правил: %d", (events["event_type"] == "alert").sum())
    logger.info("Уникальные CVE: %d", events["cves"].explode().nunique())


if __name__ == "__main__":
    raise SystemExit(run(main))
