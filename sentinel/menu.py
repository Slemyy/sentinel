"""Интерактивный выбор параметров для основной команды."""

from __future__ import annotations

import logging
import os
import sys
from argparse import Namespace
from contextlib import contextmanager, suppress
from dataclasses import replace
from pathlib import Path
from typing import Callable

from sentinel.config import ROOT, Settings
from sentinel.logger import monitoring_logs
from sentinel.monitor.output import display_path, interval, telegram_mode

logger = logging.getLogger(__name__)


@contextmanager
def menu_screen():
    # Отдельный экран сохраняет позицию и историю основной консоли.
    if not (sys.stdin.isatty() and sys.stdout.isatty()) or os.getenv("TERM") == "dumb":
        yield ""
        return
    sys.stdout.write("\033[?1049h")
    try:
        yield "\033[H\033[J"
    finally:
        sys.stdout.write("\033[?1049l")
        sys.stdout.flush()


def enabled(value: bool) -> str:
    return "да" if value else "нет"


def choose(args: Namespace, settings: Settings, redraw: str) -> str:
    mode = "локально" if args.offline else "с доступом к API"
    fmt = "JSON + CSV" if args.format == "both" else args.format.upper()
    return input(
        f"{redraw}\n  SENTINEL  /  Suricata\n"
        f" {'─' * 44}\n"
        "  1  Анализ журнала       2  Мониторинг\n"
        "  0  Выход\n\n"
        f"  3  Журнал               {display_path(args.log)}\n"
        f"  4  Режим                {mode}\n"
        f"  5  Проверять домены     {enabled(args.domains)}\n"
        f"  6  Проверять SHA-256    {enabled(args.hashes)}\n"
        f"  7  Telegram             {telegram_mode(args, settings)}\n"
        f"  8  Формат               {fmt}\n"
        f"  9  Графики              {enabled(not args.no_charts)}\n"
        f" 10  Период отчётов       {interval(settings.follow_report_interval)}\n"
        f" {'─' * 44}\n"
        "\n  Введите номер и нажмите Enter.\n"
        "\n  Номер действия > "
    ).strip()


def menu(
    args: Namespace, settings: Settings, run: Callable[[Namespace, Settings], None]
):
    args.offline = True
    args.telegram = args.force_notify = False
    notice = ""
    with suppress(EOFError, KeyboardInterrupt), menu_screen() as redraw:
        while True:
            if notice:
                sys.stdout.write(redraw)
                sys.stdout.flush()
                logger.warning(notice)
            choice = choose(args, settings, redraw if not notice else "")
            notice = ""
            if choice == "0":
                return
            if choice in ("1", "2"):
                args.follow = choice == "2"
                if args.telegram:
                    answer = input("Отправлять уведомления в Telegram? [да/Нет] ")
                    if answer.strip().lower() != "да":
                        continue
                if redraw:
                    title = "Запуск мониторинга" if args.follow else "Анализ журнала"
                    sys.stdout.write(f"{redraw}  {title}…\n")
                    sys.stdout.flush()
                try:
                    with monitoring_logs():
                        run(args, settings)
                except SystemExit as error:
                    logger.error("Команда завершилась с кодом %s", error.code)
                if sys.stdin.isatty() and sys.stdout.isatty():
                    input("\n  Нажмите Enter, чтобы вернуться в меню… ")
                continue
            if choice == "3":
                raw = input("1 — учебный, 2 — live.json или путь к файлу > ").strip()
                if raw:
                    args.log = {
                        "1": ROOT / "data/eve.json",
                        "2": ROOT / "data/live.json",
                    }.get(raw) or Path(raw).expanduser()
            elif choice == "4":
                args.offline = not args.offline
                if args.offline:
                    args.telegram = False
                else:
                    notice = "Внешним API могут передаваться публичные IP, CVE и выбранные домены и хеши"
            elif choice == "5":
                args.domains = not args.domains
            elif choice == "6":
                args.hashes = not args.hashes
            elif choice == "7":
                mode = input(
                    "0 — выключить, 1 — предпросмотр новых, 2 — отправка, 3 — предпросмотр всех > "
                ).strip()
                if mode == "2" and (args.offline or not settings.telegram_enabled):
                    notice = (
                        "Для отправки включите доступ к API и настройте Telegram в .env"
                    )
                elif mode in ("0", "1", "2", "3"):
                    args.telegram = mode == "2"
                    args.dry_run = mode in ("1", "3")
                    args.force_notify = mode == "3"
                elif mode:
                    notice = "Выберите режим Telegram от 0 до 3"
            elif choice == "8":
                args.format = {"both": "json", "json": "csv", "csv": "both"}[
                    args.format
                ]
            elif choice == "9":
                args.no_charts = not args.no_charts
            elif choice == "10":
                raw = input("Интервал в секундах > ").strip()
                if raw.isdecimal() and len(raw) <= 9 and int(raw) > 0:
                    settings = replace(settings, follow_report_interval=int(raw))
                else:
                    notice = "Укажите положительное целое число секунд"
            else:
                notice = "Выберите пункт от 0 до 10"
