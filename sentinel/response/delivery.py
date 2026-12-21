from __future__ import annotations

import logging
import re
import sqlite3
from contextlib import closing, nullcontext
from datetime import datetime, timezone
from html import unescape

from sentinel.config import Settings
from sentinel.logger import detail
from sentinel.response.actions import NotificationResult, Response
from sentinel.response.history import History
from sentinel.response.notifications import messages
from sentinel.response.telegram import TelegramClient
from sentinel.storage import notification_database

logger = logging.getLogger("sentinel.response")


def deliver(
    items: list[Response],
    settings: Settings,
    history: History,
    preview: bool,
    force: bool,
) -> None:
    pending = history.pending(items, force)
    selected = {id(item) for item in pending}
    for item in items:
        if id(item) not in selected:
            item.notification = NotificationResult("duplicate")
    if not pending:
        detail(logger, "Новых уведомлений нет")
        return

    client = TelegramClient(settings)
    icons = {} if preview else client.icons()
    parts = messages(pending, settings.telegram_message_limit, icons)
    if preview:
        logger.info("Предпросмотр | сообщений — %d", len(parts))
    for index, part in enumerate(parts, 1):
        for item in part.items:
            item.notification = NotificationResult(
                "preview" if preview else "skipped", index
            )

    for index, part in enumerate(parts, 1):
        if preview:
            logger.info("\n%s", unescape(re.sub(r"<[^>]*>", "", part.text)))
            continue
        message_id = client.send(part.text)
        if message_id is None:
            code = client.error_code
            for item in part.items:
                item.notification = NotificationResult(
                    "failed" if code else "unconfirmed", index, error_code=code
                )
            logger.warning(
                "Часть %d из %d не подтверждена. Отправка остановлена",
                index,
                len(parts),
            )
            return
        # Успешная отправка остаётся фактом даже при сбое записи SQLite.
        sent = NotificationResult("sent", index, datetime.now(timezone.utc))
        for item in part.items:
            item.notification = sent
        history.record(part.items, message_id)
        logger.info("Telegram | отправлено %d из %d", index, len(parts))


def notify(
    items: list[Response], settings: Settings, preview: bool, force: bool
) -> None:
    eligible = [item for item in items if item.notify]
    if not eligible:
        logger.info("Ни одна угроза не достигла порога уведомлений")
        return
    if not preview and not settings.telegram_enabled:
        logger.warning("Для отправки заполните TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID")
        return
    for item in eligible:
        item.notification = NotificationResult("skipped")
    try:
        with closing(notification_database(settings.cache_dir)) as db:
            history = History(db, settings.telegram_chat_id)
            with (
                nullcontext()
                if preview
                else history.delivery(settings.telegram_timeout)
            ):
                deliver(eligible, settings, history, preview, force)
    except (OSError, sqlite3.Error):
        logger.error(
            "Ошибка истории уведомлений SQLite. Отправка остановлена, проверьте чат перед повтором"
        )
    except (RuntimeError, ValueError) as error:
        logger.error("Уведомления приостановлены | %s", error)
