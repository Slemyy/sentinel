import logging
from typing import Callable

from sentinel.config import ROOT, Settings, parse_settings, read_values
from sentinel.logger import setup_logging

logger = logging.getLogger(__name__)


def run(command: Callable[[Settings], None]) -> int:
    """Общая точка запуска команд с обработкой ошибок конфигурации."""
    try:
        values = read_values()
    except (OSError, UnicodeError):
        setup_logging(ROOT / "logs")
        logger.error(
            "Не удалось прочитать настройки. Проверьте файлы .env и .env.example"
        )
        return 1

    try:
        settings = parse_settings(values)
    except (ValueError, RuntimeError) as error:
        # При ошибке настроек используем только путь к журналу и безопасные параметры.
        directory = (values.get("LOG_DIR") or "").strip() or "logs"
        try:
            log_dir = (ROOT / directory).expanduser()
        except RuntimeError:
            log_dir = ROOT / "logs"
        setup_logging(log_dir)
        if isinstance(error, ValueError):
            logger.error("Ошибка настроек: %s", error)
        else:
            logger.error("Не удалось определить домашний каталог для пути в настройках")
        return 1

    setup_logging(
        settings.log_dir,
        level=settings.console_log_level,
        file_level=settings.file_log_level,
        colors=settings.console_colors,
        timestamps=True,
        max_bytes=settings.log_max_bytes,
        backups=settings.log_backup_count,
        secrets=(
            settings.virustotal_api_key,
            settings.vulners_api_key,
            settings.telegram_bot_token,
            settings.telegram_chat_id,
        ),
    )
    try:
        command(settings)
    except Exception:
        logger.critical("Непредвиденная ошибка при выполнении команды", exc_info=True)
        return 1
    return 0
