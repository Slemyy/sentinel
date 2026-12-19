from __future__ import annotations

import argparse
import logging
from pathlib import Path

import pandas as pd

from sentinel.analysis.cve_correlation import correlate_cves
from sentinel.analysis.domain_correlation import correlate_domains
from sentinel.analysis.file_correlation import correlate_files
from sentinel.analysis.ip_correlation import correlate_ips
from sentinel.cli import run
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger("sentinel.analysis.correlation")


def correlate_events(
    events: pd.DataFrame,
    client: VirusTotalClient,
    vulners: VulnersClient | None = None,
    *,
    domains: bool = False,
    hashes: bool = False,
) -> pd.DataFrame:
    """Сохраняет одну строку на событие при проверке нескольких источников."""
    result = correlate_ips(events, client)
    # Сначала проверяем IP и файлы, чтобы DNS не израсходовал весь лимит.
    if hashes:
        result = correlate_files(result, client)
    if domains:
        result = correlate_domains(result, client)
    if vulners is not None:
        result = correlate_cves(result, vulners)
    return result


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(
        description="Сопоставление Suricata с VirusTotal и Vulners"
    )
    parser.add_argument(
        "--log", type=Path, default=settings.suricata_log_path, help="Путь к EVE JSON"
    )
    parser.add_argument(
        "--domains", action="store_true", help="Отправлять домены из DNS в VirusTotal"
    )
    parser.add_argument(
        "--hashes",
        action="store_true",
        help="Отправлять SHA-256 из fileinfo в VirusTotal",
    )
    args = parser.parse_args()
    events = load_events(args.log)
    if events.empty:
        logger.warning("Нет событий для анализа")
        return
    correlate_events(
        events,
        VirusTotalClient(settings),
        VulnersClient(settings),
        domains=args.domains,
        hashes=args.hashes,
    )


if __name__ == "__main__":
    raise SystemExit(run(main))
