from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import timezone
from uuid import uuid4

from sentinel.analysis.detection.model import Threat
from sentinel.config import RISK_LEVELS
from sentinel.response.actions import Response


def fingerprint(threat: Threat) -> str:
    """Оценка и время запуска не меняют идентификатор эпизода."""
    start = threat.start.astimezone(timezone.utc).isoformat()
    key = [threat.kind, start]
    if threat.kind == "suricata_alert":
        sid = threat.metrics.get("signature_id")
        key.extend(
            [
                str(threat.src_ip),
                str(threat.dest_ip),
                str(sid) if sid is not None else threat.subject,
            ]
        )
    else:
        key.append(threat.subject)
    return hashlib.sha256(json.dumps(key).encode()).hexdigest()


class History:
    def __init__(self, db: sqlite3.Connection, chat_id: str):
        self.db = db
        self.chat_id = chat_id

    @contextmanager
    def delivery(self, timeout: int):
        # Не держим транзакцию во время HTTP. После сбоя процесса блокировка истечёт.
        owner = uuid4().hex
        now = int(time.time())
        with self.db:
            self.db.execute("DELETE FROM notification_locks WHERE expires<=?", (now,))
            inserted = self.db.execute(
                "INSERT OR IGNORE INTO notification_locks VALUES (?,?,?)",
                (self.chat_id, now + max(300, timeout * 12), owner),
            )
        if not inserted.rowcount:
            raise RuntimeError("Уведомления для этого чата уже отправляются")
        try:
            yield
        finally:
            with self.db:
                self.db.execute(
                    "DELETE FROM notification_locks WHERE owner=?", (owner,)
                )

    def pending(self, items: list[Response], force: bool = False) -> list[Response]:
        unique: dict[str, Response] = {}
        for item in items:
            if not item.notify:
                continue
            key = fingerprint(item.threat)
            if key not in unique or (item.threat.risk_score or 0) > (
                unique[key].threat.risk_score or 0
            ):
                unique[key] = item
        if force:
            return list(unique.values())
        result = []
        for key, item in unique.items():
            previous = self.db.execute(
                "SELECT risk_level FROM notifications WHERE chat_id=? AND fingerprint=?",
                (self.chat_id, key),
            ).fetchone()
            if previous is None or RISK_LEVELS.index(
                item.threat.risk_level or ""
            ) > RISK_LEVELS.index(previous[0]):
                result.append(item)
        return result

    def record(self, items: list[Response], message_id: int) -> None:
        now = int(time.time())
        with self.db:
            self.db.executemany(
                """INSERT OR REPLACE INTO notifications
                (chat_id,fingerprint,risk_level,risk_score,sent_at,message_id)
                VALUES (?,?,?,?,?,?)""",
                [
                    (
                        self.chat_id,
                        fingerprint(r.threat),
                        r.threat.risk_level,
                        r.threat.risk_score,
                        now,
                        message_id,
                    )
                    for r in items
                ],
            )
