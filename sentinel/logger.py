import logging
import traceback
from contextlib import suppress
from datetime import date
from logging.handlers import RotatingFileHandler
from pathlib import Path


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


def setup_logging(
    log_dir: Path, *, level="INFO", max_bytes=5242880, backups=3, secrets=()
):
    """Настраивает общий журнал Sentinel и вывод в консоль."""
    logger = logging.getLogger("sentinel")
    logger.setLevel(level)
    logger.propagate = False

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    console = logging.StreamHandler()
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

    log_file.setFormatter(
        SafeFormatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s", secrets)
    )
    logger.addHandler(log_file)
