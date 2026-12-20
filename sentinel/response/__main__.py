from __future__ import annotations

import logging
import re
import sqlite3
from contextlib import closing
from html import unescape

from sentinel.analysis.detection.command import collect_threats, detection_parser
from sentinel.analysis.risk.levels import load_weights
from sentinel.analysis.risk.scoring import score_threats
from sentinel.cli import run
from sentinel.config import Settings
from sentinel.response.actions import Response, respond
from sentinel.response.history import History
from sentinel.response.notifications import messages
from sentinel.response.telegram import TelegramClient
from sentinel.storage import notification_database

logger = logging.getLogger("sentinel.response")


def deliver(
    items: list[Response], settings: Settings, history: History, force: bool
) -> None:
    with history.delivery(settings.telegram_timeout):
        pending = history.pending(items, force)
        if not pending:
            logger.info("Новых уведомлений нет")
            return
        client = TelegramClient(settings)
        parts = messages(pending, settings.telegram_message_limit, client.icons())
        for index, part in enumerate(parts, 1):
            message_id = client.send(part.text)
            if message_id is None:
                logger.warning(
                    "Часть %d из %d не подтверждена. Отправка остановлена",
                    index,
                    len(parts),
                )
                return
            history.record(part.items, message_id)
            logger.info("Telegram | отправлено %d из %d", index, len(parts))


def notify(
    items: list[Response], settings: Settings, preview: bool, force: bool
) -> None:
    if not any(item.notify for item in items):
        logger.info("Ни одна угроза не достигла порога уведомлений")
        return
    if not preview and not settings.telegram_enabled:
        logger.warning("Для отправки заполните TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID")
        return
    try:
        with closing(notification_database(settings.cache_dir)) as db:
            history = History(db, settings.telegram_chat_id)
            if preview:
                parts = messages(
                    history.pending(items, force), settings.telegram_message_limit
                )
                logger.info("Предпросмотр | сообщений — %d", len(parts))
                for part in parts:
                    logger.info("\n%s", unescape(re.sub(r"<[^>]*>", "", part.text)))
                return
            deliver(items, settings, history, force)
    except (OSError, sqlite3.Error):
        logger.error(
            "Ошибка истории уведомлений SQLite. Отправка остановлена, проверьте чат перед повтором"
        )
    except (RuntimeError, ValueError) as error:
        logger.error("Уведомления приостановлены | %s", error)


def check_telegram(settings: Settings) -> bool:
    """Проверяет доставку без чтения EVE и изменения истории угроз."""
    if not settings.telegram_enabled:
        logger.error("Для проверки заполните TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID")
        return False
    client = TelegramClient(settings)
    try:
        icons = client.icons()
    except RuntimeError as error:
        logger.error("%s", error)
        return False
    text = (
        f"{icons.get('header', '🛡️')} <b>Sentinel · Проверка связи</b>\n"
        "Бот на связи. Сюда будут приходить сводки об угрозах."
    )
    if client.send(text) is None:
        logger.error("Telegram | доставка тестового сообщения не подтверждена")
        return False
    logger.info("Telegram | тестовое сообщение отправлено")
    return True


def main(settings: Settings) -> None:
    parser = detection_parser(settings)
    parser.description = "Реагирование на угрозы"
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--test-telegram",
        action="store_true",
        help="Отправить тестовое сообщение без анализа журнала",
    )
    mode.add_argument(
        "--telegram", action="store_true", help="Отправить сводку в Telegram"
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="Показать текст сводки без отправки"
    )
    parser.add_argument(
        "--force-notify",
        action="store_true",
        help="Включить ранее отправленные события",
    )
    args = parser.parse_args()
    if args.test_telegram:
        if args.offline or args.force_notify or args.domains or args.hashes:
            parser.error("--test-telegram запускается отдельно от анализа")
        if not check_telegram(settings):
            parser.exit(1)
        return
    if args.telegram and args.offline:
        parser.error("--offline запрещает отправку в Telegram")
    if args.force_notify and not (args.telegram or args.dry_run):
        parser.error("--force-notify требует --telegram или --dry-run")
    try:
        weights = load_weights(settings.risk_weights_path)
    except ValueError as error:
        parser.error(str(error))

    threats = score_threats(collect_threats(args, settings), settings, weights)
    items = [respond(t, settings) for t in threats]
    logger.info(
        "Угроз — %d | имитаций — %d | достигли порога уведомлений — %d",
        len(items),
        sum(bool(r.simulation) for r in items),
        sum(r.notify for r in items),
    )
    if args.telegram or args.dry_run:
        notify(items, settings, args.dry_run, args.force_notify)


if __name__ == "__main__":
    raise SystemExit(run(main))
