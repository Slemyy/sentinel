from __future__ import annotations

import logging
from argparse import Namespace
from pathlib import Path

from sentinel.config import ROOT, Settings
from sentinel.reporting.model import Report

logger = logging.getLogger(__name__)


def display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def telegram_mode(args: Namespace, settings: Settings) -> str:
    if args.dry_run:
        return (
            "предпросмотр всех без отправки"
            if args.force_notify
            else "предпросмотр новых без отправки"
        )
    if not args.telegram:
        return "выключен"
    return "отправка включена" if settings.telegram_enabled else "нет токена или чата"


def interval(seconds: int) -> str:
    if seconds % 60 == 0:
        return f"{seconds // 60} мин"
    return f"{seconds} с"


def startup(args: Namespace, settings: Settings, offset: int) -> None:
    checks = ["IP", "CVE"]
    if args.domains:
        checks.append("домены")
    if args.hashes:
        checks.append("SHA-256")
    mode = (
        "локально, только журнал и кеш"
        if args.offline
        else "журнал, кеш и настроенные API"
    )
    logger.info(
        "Мониторинг запущен\n"
        "          Журнал      %s · %s\n"
        "          Проверки    %s · %s\n"
        "          Telegram    %s\n"
        "          Интервалы   чтение %d с · анализ %d с · отчёт %s",
        display_path(args.log),
        f"продолжение с байта {offset}" if offset else "с начала файла",
        ", ".join(checks),
        mode,
        telegram_mode(args, settings),
        settings.follow_poll_interval,
        settings.follow_batch_interval,
        interval(settings.follow_report_interval),
    )


def period_summary(report: Report, path: Path) -> None:
    stats = report.sources["suricata"]
    risk = report.summary["by_risk_level"]
    telegram = report.response["telegram"]
    duration = report.metadata["duration_seconds"]
    lines = [
        "Сводка · менее 0,1 с" if duration < 0.1 else f"Сводка за {duration:.1f} с",
        f"Строк {stats['total_events']} · обработано {stats['processed_events']} · пропущено {stats['ignored_events']} · повреждено {stats['invalid_events']}",
        f"DNS {stats['dns']} · срабатываний Suricata {stats['alerts']} · файловых событий {stats['fileinfo']}",
        f"Угроз {report.summary['total_threats']} · критических {risk['critical']} · высоких {risk['high']} · средних {risk['medium']} · низких {risk['low']}",
    ]
    for key, name in (("virustotal", "VirusTotal"), ("vulners", "Vulners")):
        api = report.sources[key]
        if api["status"] == "unused":
            continue
        values = (
            ("запросов", api["api_requests"]),
            ("из кеша", api["cache_hits"]),
            ("без данных", api["no_data"]),
            ("пропущено", api["skipped"]),
            ("ошибок", api["errors"]),
        )
        lines.append(
            name + " · " + " · ".join(f"{label} {n}" for label, n in values if n)
        )
    if report.metadata["preview"] or report.metadata["telegram_enabled"]:
        labels = {
            "preview": "в предпросмотре",
            "sent": "отправлено",
            "duplicates": "повторов исключено",
            "failed": "ошибок",
            "skipped": "пропущено",
            "unconfirmed": "без подтверждения",
        }
        parts = [f"{label} {telegram[k]}" for k, label in labels.items() if telegram[k]]
        lines.append("Telegram · " + (" · ".join(parts) or "порог не достигнут"))
    lines.append(f"Сохранено в {display_path(path)}")
    logger.info(
        "\n          ".join(lines),
        extra={"label": "ОТЧЁТ", "tone": "success", "section": True},
    )
