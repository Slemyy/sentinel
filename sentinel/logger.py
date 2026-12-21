import logging
import os
import shutil
import traceback
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import date
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import ClassVar

_detail_level = ContextVar("detail_level", default=logging.INFO)


@contextmanager
def monitoring_logs():
    """В постоянном режиме оставляем детали каждого пакета для отладки."""
    token = _detail_level.set(logging.DEBUG)
    try:
        yield
    finally:
        _detail_level.reset(token)


def detail(logger: logging.Logger, message: str, *args):
    logger.log(_detail_level.get(), message, *args)


class SafeFormatter(logging.Formatter):
    """Скрывает известные секреты в сообщениях обоих обработчиков."""

    def __init__(self, fmt, secrets):
        super().__init__(fmt, datefmt="%Y-%m-%d %H:%M:%S")
        self.secrets = sorted(filter(None, secrets), key=len, reverse=True)

    def format(self, record):
        message = super().format(record)
        for secret in self.secrets:
            message = message.replace(secret, "***")
        return message

    def formatException(self, ei):
        # Текст исключения и строки исходного кода могут содержать ключи и URL.
        kind, _, trace = ei
        if kind is None:
            return "Нет данных об исключении"
        frames = [
            f"{Path(frame.filename).name}:{frame.lineno} ({frame.name})"
            for frame in traceback.extract_tb(trace)
        ]
        return f"{kind.__name__}: {' -> '.join(frames)}"


class ConsoleFormatter(SafeFormatter):
    palette: ClassVar[dict] = {
        "DEBUG": "90",
        "INFO": "36",
        "WARNING": "33",
        "ERROR": "31",
        "CRITICAL": "1;31",
        "low": "32",
        "medium": "33",
        "high": "38;5;208",
        "critical": "1;31",
        "change": "35",
        "success": "32",
    }

    def __init__(self, secrets, colors):
        super().__init__("%(message)s", secrets)
        self.colors = colors

    def paint(self, text, color):
        if not self.colors:
            return text
        return f"\033[{color}m{text}\033[0m"

    def format(self, record):
        stamp = self.formatTime(record, "%H:%M:%S")
        label = getattr(record, "label", record.levelname)
        tone = getattr(record, "tone", record.levelname)
        heading = self.paint(label, self.palette.get(tone, "0"))
        message = super().format(record).replace("\033", "")
        text = f"{self.paint(stamp, '90')}  {heading}  {message}"
        if getattr(record, "section", False):
            width = min(88, shutil.get_terminal_size().columns - 1)
            rule = self.paint("─" * width, "90")
            body, _, footer = text.rpartition("\n")
            return f"\n{rule}\n{body}\n\n{footer}\n{rule}\n"
        return text


class JournalHandler(RotatingFileHandler):
    def shouldRollover(self, record):
        # Выбираем файл по местному времени записи до проверки её размера.
        day = date.fromtimestamp(record.created)
        path = Path(self.baseFilename).with_name(f"sentinel-{day}.log")
        if str(path) != self.baseFilename:
            if self.stream is not None:
                self.stream.close()
                self.stream = None
            self.baseFilename = str(path)
        return super().shouldRollover(record)

    def handleError(self, record):
        # При сбое записи не пытаемся записать в тот же файл сообщение об ошибке.
        logger = logging.getLogger("sentinel")
        logger.removeHandler(self)
        with suppress(OSError):
            self.close()
        logger.error("Запись в журнал прервана, вывод только в консоль")


def supports_color(stream) -> bool:
    return (
        stream.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"
    )


def setup_logging(
    log_dir: Path,
    *,
    level="INFO",
    file_level=None,
    colors=False,
    timestamps=False,
    max_bytes=5242880,
    backups=3,
    secrets=(),
):
    """Настраивает общий журнал Sentinel и вывод в консоль."""
    logger = logging.getLogger("sentinel")
    file_level = file_level or level
    logger.setLevel(min(logging.getLevelName(level), logging.getLevelName(file_level)))
    logger.propagate = False

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    console = logging.StreamHandler()
    console.setLevel(level)
    if timestamps:
        use_color = colors and supports_color(console.stream)
        console.setFormatter(ConsoleFormatter(secrets, use_color))
    else:
        console.setFormatter(SafeFormatter("%(levelname)s | %(message)s", secrets))
    logger.addHandler(console)

    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = JournalHandler(
            log_dir / f"sentinel-{date.today()}.log",
            delay=True,
            maxBytes=max_bytes,
            backupCount=backups,
            encoding="utf-8",
        )
    except (OSError, ValueError):
        logger.error("Журнал недоступен, вывод только в консоль")
        return

    log_file.setLevel(file_level)
    log_file.setFormatter(
        SafeFormatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s", secrets)
    )
    logger.addHandler(log_file)
