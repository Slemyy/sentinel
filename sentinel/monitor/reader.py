from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Position:
    device: int
    inode: int
    offset: int
    tail: bytes


class Reader:
    """Читает только законченные строки. Смещение измеряется в байтах."""

    def __init__(self, path: Path, position: Position | None = None):
        self.path = path
        self.position = position
        self.stream: BinaryIO | None = None
        self.waiting = False

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def poll(self, limit: int = 1000) -> list[bytes]:
        lines = []
        try:
            if self.stream is None:
                self.stream = self.path.open("rb")
            stream = self.stream
            info = os.fstat(stream.fileno())
            key = info.st_dev, info.st_ino
            pos = self.position
            offset = 0
            tail = b""
            if pos and key == (pos.device, pos.inode) and info.st_size >= pos.offset:
                # После copytruncate размер файла может уже превысить прежний.
                stream.seek(0, os.SEEK_END)
                stream.seek(pos.offset - len(pos.tail))
                if stream.read(len(pos.tail)) == pos.tail:
                    offset, tail = pos.offset, pos.tail
            stream.seek(offset)
            for _ in range(limit):
                line = stream.readline()
                if not line.endswith(b"\n"):
                    break
                lines.append(line)
                offset += len(line)
                tail = (tail + line[-64:])[-64:]
            self.position = Position(*key, offset, tail)
            if len(lines) < limit:
                current = self.path.stat()
                if key != (current.st_dev, current.st_ino):
                    self.close()
                    logger.info(
                        "Ротация %s, следующий опрос начнётся с нового файла", self.path
                    )
            if self.waiting:
                logger.info("Журнал доступен. Чтение возобновлено")
            self.waiting = False
        except FileNotFoundError:
            if not self.waiting:
                logger.info("Ожидание файла %s", self.path)
            self.waiting = True
        except OSError as error:
            if not self.waiting:
                logger.warning(
                    "Не удалось прочитать %s. Повторю попытку (%s)",
                    self.path,
                    error.strerror,
                )
            self.waiting = True
        return lines
