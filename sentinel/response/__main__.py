from __future__ import annotations

import logging

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.response.command import execute, response_parser
from sentinel.response.telegram import TelegramClient

logger = logging.getLogger("sentinel.response")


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
    parser = response_parser(settings, allow_test=True)
    args = parser.parse_args()
    if args.test_telegram:
        if args.offline or args.force_notify or args.domains or args.hashes:
            parser.error("--test-telegram запускается отдельно от анализа")
        if not check_telegram(settings):
            parser.exit(1)
        return
    execute(args, settings, parser)


if __name__ == "__main__":
    raise SystemExit(run(main))
