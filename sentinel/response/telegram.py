from __future__ import annotations

import logging
import re
import time
from urllib.parse import unquote

import requests

from sentinel.config import Settings

logger = logging.getLogger(__name__)

# Подбираем значки по стандартному эмодзи, который автор связал с рисунком.
ICONS = {
    "header": ("🛡️", "🔒", "🔔", "📋", "📊", "📝"),
    "critical": ("🔴", "🚨", "🆘", "❗", "‼️"),
    "high": ("🟠", "⚠️", "🔶", "❕"),
    "medium": ("🟡", "🔸"),
    "low": ("🟢", "ℹ️"),
}


class TelegramClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.plain = False
        self.error_code: int | None = None

    def _description(self, data: dict) -> str:
        # Используем только описание ошибки, без тела запроса и URL бота.
        description = data.get("description")
        if not isinstance(description, str) or not description.strip():
            return "причина не указана"
        text = unquote(description)
        for secret in (
            self.settings.telegram_bot_token,
            self.settings.telegram_chat_id,
        ):
            if secret:
                text = text.replace(secret, "***")
        return " ".join(text.split())[:300]

    def _request(self, method: str, payload: dict) -> tuple[int, dict]:
        url = f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/{method}"
        for attempt in range(2):
            try:
                response = requests.post(
                    url,
                    json=payload,
                    timeout=self.settings.telegram_timeout,
                    allow_redirects=False,
                )
            except requests.RequestException:
                # Текст исключения requests может содержать URL с токеном.
                logger.warning(
                    "Telegram | %s | нет подтверждения, проверьте соединение и чат",
                    method,
                )
                return 0, {}
            try:
                data = response.json()
            except ValueError:
                data = None
            if not isinstance(data, dict):
                logger.warning(
                    "Telegram | %s | HTTP %d | ответ не содержит объекта JSON",
                    method,
                    response.status_code,
                )
                return 0, {}
            if (
                response.status_code == 200
                and data.get("ok") is True
                and isinstance(data.get("result"), dict)
            ):
                return 200, data["result"]
            params = data.get("parameters")
            wait = params.get("retry_after") if isinstance(params, dict) else None
            if (
                response.status_code == 429
                and not attempt
                and isinstance(wait, int)
                and 0 < wait <= self.settings.telegram_timeout
            ):
                logger.warning("Telegram | повтор через %d с", wait)
                time.sleep(wait)
                continue
            logger.warning(
                "Telegram | %s | HTTP %d | %s%s",
                method,
                response.status_code,
                self._description(data),
                f" | retry_after={wait}"
                if response.status_code == 429 and isinstance(wait, int)
                else "",
            )
            if (
                method == "sendMessage"
                and "chat not found" in str(data.get("description")).lower()
            ):
                logger.warning(
                    "Проверьте TELEGRAM_CHAT_ID. Для личного чата нажмите «Запустить» в диалоге с ботом"
                )
                return response.status_code, {"chat_not_found": True}
            return response.status_code, {}
        return 0, {}

    def icons(self) -> dict[str, str]:
        name = self.settings.telegram_emoji_set
        if not name:
            return {}
        status, data = self._request("getStickerSet", {"name": name})
        if status == 429:
            raise RuntimeError("Telegram ограничил запросы к набору эмодзи")
        stickers = data.get("stickers")
        if not isinstance(stickers, list):
            return {}
        available = {}
        for sticker in stickers:
            if not isinstance(sticker, dict):
                continue
            emoji = sticker.get("emoji")
            identifier = sticker.get("custom_emoji_id")
            if (
                isinstance(emoji, str)
                and isinstance(identifier, str)
                and re.fullmatch(r"[0-9]{1,20}", identifier)
            ):
                available[emoji.replace("\ufe0f", "")] = identifier
        result = {}
        for key, choices in ICONS.items():
            for emoji in choices:
                identifier = available.get(emoji.replace("\ufe0f", ""))
                if identifier:
                    result[key] = (
                        f'<tg-emoji emoji-id="{identifier}">{emoji}</tg-emoji>'
                    )
                    break
        return result

    def send(self, text: str) -> int | None:
        self.error_code = None
        payload = {
            "chat_id": self.settings.telegram_chat_id,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        for _ in range(2):
            if self.plain:
                text = re.sub(r'<tg-emoji emoji-id="[0-9]+">|</tg-emoji>', "", text)
            status, result = self._request("sendMessage", dict(payload, text=text))
            self.error_code = status if status >= 400 else None
            if result.get("chat_not_found"):
                return None
            if status == 400 and "<tg-emoji " in text:
                self.plain = True
                continue
            message_id = result.get("message_id")
            return (
                message_id if isinstance(message_id, int) and message_id > 0 else None
            )
        return None
