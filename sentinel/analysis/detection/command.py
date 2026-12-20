from __future__ import annotations

import argparse
import logging
from dataclasses import replace
from pathlib import Path

from sentinel.analysis.correlation import correlate_events
from sentinel.analysis.detection import detect_threats
from sentinel.analysis.detection.model import Threat
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger("sentinel.analysis.detection")


def detection_parser(settings: Settings) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Обнаружение потенциальных угроз")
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


def collect_threats(args: argparse.Namespace, settings: Settings) -> list[Threat]:
    events = load_events(args.log)
    if events.empty:
        logger.warning("Нет событий для анализа")
        return []

    if args.offline:
        settings = replace(settings, virustotal_api_key="", vulners_api_key="")
    enriched = correlate_events(
        events,
        VirusTotalClient(settings),
        VulnersClient(settings),
        domains=args.domains,
        hashes=args.hashes,
    )
    return detect_threats(enriched, settings)
