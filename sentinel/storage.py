from __future__ import annotations

import json
import logging
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)

# Сохраняем исходную схему VirusTotal, чтобы старый кеш оставался доступным.
TABLES = {
    "virustotal": ("vt_reports", "ip"),
    "domains": ("vt_domains", "domain"),
    "files": ("vt_files", "sha256"),
    "vulners": ("vulners_reports", "cve"),
}


class ReportCache:
    """Хранит последние успешные ответы одного источника в общей базе SQLite."""

    def __init__(self, directory: Path, source: str, ttl_hours: int):
        self.database = directory / "sentinel.sqlite3"
        self.table, self.key = TABLES[source]
        self.ttl = ttl_hours * 3600

    def get_many(
        self, keys: list[str], *, validate: Callable[[dict], bool] | None = None
    ) -> dict:
        reports = {}
        if not keys or not self.database.exists():
            return reports
        cutoff = time.time() - self.ttl
        try:
            with closing(sqlite3.connect(self.database)) as db:
                if not db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (self.table,),
                ).fetchone():
                    return reports
                # Имена таблиц и колонок берём из TABLES, значения передаём отдельно.
                for start in range(0, len(keys), 500):
                    batch = keys[start : start + 500]
                    params = ",".join("?" for _ in batch)
                    rows = db.execute(
                        f"SELECT {self.key}, report, checked_at FROM {self.table} "
                        f"WHERE checked_at > ? AND {self.key} IN ({params})",
                        (cutoff, *batch),
                    )
                    for key, raw, checked_at in rows:
                        try:
                            data = json.loads(raw)
                            if (
                                not isinstance(data, dict)
                                or type(checked_at) is not int
                            ):
                                raise ValueError
                            if validate and not validate(data):
                                raise ValueError
                            reports[key] = dict(
                                data, checked_at=checked_at, status="cached"
                            )
                        except (TypeError, ValueError, RecursionError):
                            logger.warning("Повреждена запись в %s", self.table)
        except (OSError, sqlite3.Error) as error:
            logger.warning("Не удалось прочитать кеш %s: %s", self.table, error)
        return reports

    def save_many(self, reports: dict, checked_at: int) -> None:
        if not reports:
            return
        try:
            self.database.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute(
                    f"CREATE TABLE IF NOT EXISTS {self.table} ("
                    f"{self.key} TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, report TEXT NOT NULL)"
                )
                db.executemany(
                    f"INSERT OR REPLACE INTO {self.table} ({self.key}, checked_at, report) VALUES (?, ?, ?)",
                    [
                        (key, checked_at, json.dumps(data))
                        for key, data in reports.items()
                    ],
                )
        except (OSError, sqlite3.Error) as error:
            logger.warning("Не удалось сохранить кеш %s: %s", self.table, error)


def notification_database(directory: Path) -> sqlite3.Connection:
    """Открывает общую базу и подготавливает историю отправки."""
    directory.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(directory / "sentinel.sqlite3")
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS notifications (
            chat_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
            risk_level TEXT NOT NULL, risk_score REAL NOT NULL,
            sent_at INTEGER NOT NULL, message_id INTEGER NOT NULL,
            PRIMARY KEY (chat_id, fingerprint)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS notification_locks (
            chat_id TEXT PRIMARY KEY, expires INTEGER NOT NULL, owner TEXT NOT NULL
        )""")
    except sqlite3.Error:
        db.close()
        raise
    return db
