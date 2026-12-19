import argparse
import logging
from pathlib import Path

from sentinel.analysis.correlation import correlate_events
from sentinel.cli import run
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger("sentinel.analysis.correlation")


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
