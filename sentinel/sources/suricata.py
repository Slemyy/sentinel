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
    "signature_id",
    "severity",
    "cves",
    "filename",
    "file_size",
    "sha256",
]


class EventRow(TypedDict):
    """Строка таблицы событий, полученная из одного события Suricata."""

    timestamp: pd.Timestamp
    event_type: str
    src_ip: str
    dest_ip: str
    domains: list[str]
    signature: str | None
    signature_id: int | None
    severity: int | None
    cves: list[str]
    filename: str | None
    file_size: int | None
    sha256: str | None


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
    """Отбирает DNS-запросы, срабатывания правил и сведения о файлах."""
    if not isinstance(event, dict):
        raise TypeError("ожидался объект JSON")
    kind = event["event_type"]
    if kind not in ("dns", "alert", "fileinfo"):
        return None

    details = event[kind]
    if not isinstance(details, dict):
        raise TypeError("неверный формат события")

    domains: list[str] = []
    cves: list[str] = []
    signature = None
    signature_id = severity = None
    filename = file_size = sha256 = None
    if kind == "dns":
        # В EVE v2 имя хранится в самом dns, в v3 — в списке queries.
        if details["type"] not in ("query", "request"):
            return None
        queries = details.get("queries", [details])
        if not isinstance(queries, list) or not queries:
            raise ValueError("пустой или некорректный список DNS-запросов")
        domains = [query["rrname"] for query in queries]
        if not all(isinstance(name, str) and name.strip() for name in domains):
            raise ValueError("ожидались непустые имена DNS")
    elif kind == "alert":
        signature = details["signature"]
        if not isinstance(signature, str):
            raise TypeError("ожидалось название сигнатуры")
        sid = details.get("signature_id")
        priority = details.get("severity")
        if type(sid) is int and sid > 0:
            signature_id = sid
        if type(priority) is int and priority > 0:
            severity = priority
        cves = extract_cves(details)
    else:
        filename = details.get("filename")
        file_size = details.get("size")
        digest = details.get("sha256")
        # Хеш неполной передачи нельзя считать хешем исходного файла.
        if (
            details.get("state") == "CLOSED"
            and not details.get("gaps")
            and isinstance(digest, str)
            and re.fullmatch(r"[a-fA-F0-9]{64}", digest)
        ):
            sha256 = digest.lower()

    if not all(isinstance(event[field], str) for field in ("src_ip", "dest_ip")):
        raise TypeError("ожидались IP-адреса в виде строк")
    if not isinstance(event["timestamp"], str):
        raise TypeError("ожидалась строка времени EVE")
    # Встроенные типы Pylance не учитывают конструктор Timestamp из строки.
    timestamp = pd.Timestamp(event["timestamp"])  # pyright: ignore[reportCallIssue]
    if not isinstance(timestamp, pd.Timestamp) or timestamp.tzinfo is None:
        raise ValueError("ожидалось время с часовым поясом")

    return {
        "timestamp": timestamp.tz_convert("UTC"),
        "event_type": kind,
        "src_ip": str(ip_address(event["src_ip"])),
        "dest_ip": str(ip_address(event["dest_ip"])),
        "domains": domains,
        "signature": signature,
        "signature_id": signature_id,
        "severity": severity,
        "cves": cves,
        "filename": filename,
        "file_size": file_size,
        "sha256": sha256,
    }


def load_events(path: Path, stats: dict | None = None) -> pd.DataFrame:
    """Читает EVE JSON построчно, сохраняя события до и после повреждённых строк."""
    rows = []
    total = invalid = 0
    read_error = False
    try:
        # Декодируем строки отдельно, чтобы пережить ошибку кодировки.
        with path.open("rb") as stream:
            for number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                total += 1
                try:
                    row = parse_event(json.loads(line))
                except (
                    KeyError,
                    TypeError,
                    ValueError,
                    OverflowError,
                    RecursionError,
                ) as error:
                    invalid += 1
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
        read_error = True
        logger.error("Не удалось прочитать %s: %s", path, error)

    events = pd.DataFrame(rows, columns=COLUMNS)
    if stats is not None:
        counts = events["event_type"].value_counts().to_dict()
        status = "ok"
        if invalid or read_error:
            status = "partial" if rows else "error"
        stats.update(
            status=status,
            total_events=total,
            processed_events=len(rows),
            ignored_events=total - invalid - len(rows),
            invalid_events=invalid,
            dns=int(counts.get("dns", 0)),
            alerts=int(counts.get("alert", 0)),
            fileinfo=int(counts.get("fileinfo", 0)),
        )
    return events


def main(settings: Settings) -> None:
    events = load_events(settings.suricata_log_path)
    logger.info("DNS-запросы: %d", (events["event_type"] == "dns").sum())
    logger.info("Срабатывания правил: %d", (events["event_type"] == "alert").sum())
    logger.info("Файловых событий: %d", (events["event_type"] == "fileinfo").sum())
    logger.info("Уникальные SHA-256: %d", events["sha256"].nunique())
    logger.info("Уникальные CVE: %d", events.explode("cves")["cves"].nunique())


if __name__ == "__main__":
    raise SystemExit(run(main))
