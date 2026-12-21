from __future__ import annotations

import argparse
import logging
import time
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.config import Settings
from sentinel.reporting.csv_report import write_csv
from sentinel.reporting.json_report import write_json
from sentinel.reporting.model import Report, build_report
from sentinel.response.command import execute, response_parser, validate_options

logger = logging.getLogger("sentinel.reporting")


def save_report(report: Report, output: Path, fmt: str, *, charts: bool = True) -> Path:
    stamp = report.metadata["generated_at"][:19].replace("T", "_").replace(":", "-")
    output.mkdir(parents=True, exist_ok=True)
    # Готовая папка появляется только после успешной записи всех файлов.
    with TemporaryDirectory(dir=output) as temp:
        staging = Path(temp) / "report"
        staging.mkdir()
        if fmt in ("json", "both"):
            write_json(report, staging / "report.json")
        if fmt in ("csv", "both"):
            write_csv(report, staging / "report.csv")
        if charts:
            from sentinel.reporting.charts import write_charts

            write_charts(report, staging)
        for index in count():
            destination = output / (stamp if not index else f"{stamp}_{index}")
            if destination.exists():
                continue
            try:
                return staging.rename(destination)
            except OSError:
                if not destination.exists():
                    raise
    raise RuntimeError("Не удалось выбрать каталог отчёта")


def main(settings: Settings, *, prog: str = "python -m sentinel.reporting") -> None:
    parser = response_parser(settings)
    parser.prog = prog
    parser.description = "Sentinel — анализ журнала Suricata, реагирование и отчёты"
    parser.epilog = "Для запуска без сетевых запросов используйте --offline. Для отправки в Telegram требуется --telegram."
    parser.add_argument(
        "--format",
        choices=("json", "csv", "both"),
        default="both",
        help="Формат отчёта (по умолчанию оба)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=settings.report_dir,
        help="Родительский каталог отчётов",
    )
    parser.add_argument(
        "--no-charts", action="store_true", help="Сохранить отчёт без графиков PNG"
    )
    parser.add_argument(
        "--follow", action="store_true", help="Следить за новыми строками EVE до Ctrl+C"
    )
    parser.add_argument(
        "--menu", action="store_true", help="Выбрать действие и параметры в терминале"
    )
    args = parser.parse_args()
    if args.menu:
        from sentinel.menu import menu

        menu(
            args, settings, lambda options, config: run_report(options, config, parser)
        )
    else:
        run_report(args, settings, parser)


def run_report(
    args: argparse.Namespace, settings: Settings, parser: argparse.ArgumentParser
) -> None:
    if args.follow:
        from sentinel.monitor.command import follow

        validate_options(args, parser)
        follow(args, settings)
        return
    start = time.monotonic()
    sources = {}
    items = execute(args, settings, parser, sources)
    report = build_report(
        items,
        sources,
        log=args.log,
        duration=time.monotonic() - start,
        offline=args.offline,
        domains=args.domains,
        hashes=args.hashes,
        telegram=args.telegram and settings.telegram_enabled,
        preview=args.dry_run,
        cvss_threshold=args.cvss_threshold,
    )
    try:
        path = save_report(report, args.output, args.format, charts=not args.no_charts)
    except (OSError, ValueError, TypeError) as error:
        logger.error(
            "Не удалось сохранить отчёт в %s (%s)", args.output, type(error).__name__
        )
        parser.exit(1)
    if args.menu:
        from sentinel.monitor.output import period_summary

        period_summary(report, path)
    else:
        levels = report.summary["by_risk_level"]
        logger.info(
            "Риск | низкий %d | средний %d | высокий %d | критический %d",
            levels["low"],
            levels["medium"],
            levels["high"],
            levels["critical"],
        )
        logger.info("Отчёт сохранён в %s", path)
    if sources["suricata"]["status"] == "error":
        parser.exit(3)
