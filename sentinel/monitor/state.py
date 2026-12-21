from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from sentinel.monitor.reader import Position


class Checkpoint:
    """Смещение и контекст окон фиксируются одной транзакцией."""

    def __init__(self, directory: Path, path: Path):
        directory.mkdir(parents=True, exist_ok=True)
        self.key = str(path.resolve())
        self.db = sqlite3.connect(directory / "sentinel.sqlite3")
        self.db.execute("""CREATE TABLE IF NOT EXISTS follow_positions (
            path TEXT PRIMARY KEY, device INTEGER, inode INTEGER,
            offset INTEGER, tail BLOB, context TEXT)""")

    def load(self) -> tuple[Position | None, list]:
        row = self.db.execute(
            "SELECT device,inode,offset,tail,context FROM follow_positions WHERE path=?",
            (self.key,),
        ).fetchone()
        if not row:
            return None, []
        return Position(*row[:4]), json.loads(row[4])

    def save(self, position: Position, context: list):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO follow_positions VALUES (?,?,?,?,?,?)",
                (
                    self.key,
                    position.device,
                    position.inode,
                    position.offset,
                    position.tail,
                    json.dumps(context),
                ),
            )

    def close(self):
        self.db.close()
