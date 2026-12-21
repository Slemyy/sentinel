from __future__ import annotations

import argparse
import logging

from sentinel.analysis.detection.command import collect_threats, detection_parser
from sentinel.analysis.risk.levels import load_weights
from sentinel.analysis.risk.scoring import score_threats
from sentinel.config import Settings
from sentinel.response.actions import Response, decide, respond
from sentinel.response.cards import log_threat
from sentinel.response.delivery import notify

logger = logging.getLogger("sentinel.response")


def response_parser(
    settings: Settings, *, allow_test: bool = False
) -> argparse.ArgumentParser:
    parser = detection_parser(settings)
    parser.description = "Реагирование на угрозы"
    mode = parser.add_mutually_exclusive_group()
    if allow_test:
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
    return parser


def validate_options(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if args.telegram and args.offline:
        parser.error("--offline запрещает отправку в Telegram")
    if args.force_notify and not (args.telegram or args.dry_run):
        parser.error("--force-notify требует --telegram или --dry-run")


def execute(
    args: argparse.Namespace,
    settings: Settings,
    parser: argparse.ArgumentParser,
    sources: dict | None = None,
) -> list[Response]:
    """Единый проход от загрузки журнала до результата отправки."""
    validate_options(args, parser)
    try:
        weights = load_weights(settings.risk_weights_path)
    except ValueError as error:
        parser.error(str(error))

    threats = score_threats(collect_threats(args, settings, sources), settings, weights)
    if getattr(args, "menu", False):
        items = [decide(t, settings) for t in threats]
        for item in items:
            log_threat(item, settings)
    else:
        items = [respond(t, settings) for t in threats]
        logger.info(
            "Угроз — %d | имитаций — %d | достигли порога уведомлений — %d",
            len(items),
            sum(bool(r.simulation) for r in items),
            sum(r.notify for r in items),
        )
    if args.telegram or args.dry_run:
        notify(items, settings, args.dry_run, args.force_notify)
    return items
