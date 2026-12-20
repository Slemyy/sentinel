from __future__ import annotations

import argparse
import logging
from dataclasses import replace
from pathlib import Path

from sentinel.analysis.correlation import correlate_events
from sentinel.analysis.detection import detect_threats
from sentinel.analysis.detection.model import Threat
from sentinel.analysis.detection.stats import source_stats
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger("sentinel.analysis.detection")


def cvss_threshold(value: str) -> float:
    try:
        score = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Укажите числовой порог CVSS") from None
    if not 0 <= score <= 10:
        raise argparse.ArgumentTypeError("Порог CVSS должен быть от 0 до 10")
    return score


def detection_parser(settings: Settings) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Обнаружение потенциальных угроз", allow_abbrev=False
    )
    parser.add_argument(
        "--cvss-threshold",
        type=cvss_threshold,
        default=settings.cvss_threshold,
        help="Минимальный CVSS для правила уязвимостей (по умолчанию %(default)s)",
    )
    parser.add_argument(
        "--log", type=Path, default=settings.suricata_log_path, help="Путь к EVE JSON"
    )
    parser.add_argument(
        "--domains", action="store_true", help="Проверять домены через VirusTotal"
    )
    parser.add_argument(
        "--hashes", action="store_true", help="Проверять SHA-256 через VirusTotal"
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Использовать только журнал и свежие данные SQLite",
    )
    return parser


def collect_threats(
    args: argparse.Namespace, settings: Settings, sources: dict | None = None
) -> list[Threat]:
    stats = sources.setdefault("suricata", {}) if sources is not None else None
    events = load_events(args.log, stats)
    if events.empty:
        if sources is not None:
            sources.update(source_stats(events, 0, 0))
        logger.warning("Нет событий для анализа")
        return []

    if hasattr(args, "cvss_threshold"):
        settings = replace(settings, cvss_threshold=args.cvss_threshold)
    if args.offline:
        settings = replace(settings, virustotal_api_key="", vulners_api_key="")
    vt = VirusTotalClient(settings)
    vulners = VulnersClient(settings)
    enriched = correlate_events(
        events,
        vt,
        vulners,
        domains=args.domains,
        hashes=args.hashes,
    )
    if sources is not None:
        sources.update(
            source_stats(
                enriched,
                settings.virustotal_max_requests - vt.remaining,
                settings.vulners_max_requests - vulners.remaining,
            )
        )
    return detect_threats(enriched, settings)
