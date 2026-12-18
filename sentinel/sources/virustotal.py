from __future__ import annotations

import argparse
import json
import logging
import time
from ipaddress import ip_address

import requests

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.storage import ReportCache

logger = logging.getLogger("sentinel.sources.virustotal")
API_URL = "https://www.virustotal.com/api/v3/ip_addresses"
VERDICTS = ("malicious", "suspicious", "harmless", "undetected")


def is_public(address) -> bool:
    """Разрешает проверку только глобальных адресов без локальной зоны."""
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and "%" not in str(address)
    )


def parse_report(payload: dict) -> dict:
    """Извлекает статистику последнего анализа и сведения о сети."""
    attributes = payload["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    report = {name: stats[name] for name in VERDICTS}
    if any(type(count) is not int or count < 0 for count in report.values()):
        raise ValueError("некорректное число вердиктов")
    for name in ("reputation", "country", "as_owner", "last_analysis_date"):
        report[name] = attributes.get(name)
    return report


class VirusTotalClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.cache = ReportCache(
            settings.cache_dir, "virustotal", settings.virustotal_cache_ttl_hours
        )
        self.remaining = settings.virustotal_max_requests
        self.next_request = 0.0
        self.stop_reason = None

    def _request(self, ip: str) -> dict:
        if not self.settings.virustotal_api_key:
            return {"status": "no_key"}
        if self.stop_reason:
            return {"status": self.stop_reason}
        if not self.remaining:
            return {"status": "limit"}

        # Каждая попытка расходует локальный лимит, включая тайм-ауты.
        delay = self.next_request - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        self.next_request = time.monotonic() + self.settings.virustotal_request_interval
        self.remaining -= 1
        try:
            response = requests.get(
                f"{API_URL}/{ip}",
                headers={"x-apikey": self.settings.virustotal_api_key},
                timeout=self.settings.request_timeout,
                allow_redirects=False,
            )
        except requests.RequestException as error:
            logger.warning("VirusTotal, %s: %s", ip, type(error).__name__)
            return {"status": "error"}

        code = response.status_code
        if code != 200:
            logger.warning("VirusTotal, %s: HTTP %d", ip, code)
            if code in (401, 403, 429):
                self.stop_reason = "rate_limited" if code == 429 else "access_denied"
            return {
                "status": self.stop_reason or ("not_found" if code == 404 else "error")
            }

        try:
            report = parse_report(response.json())
        except (ValueError, KeyError, TypeError):
            logger.warning("Некорректный ответ VirusTotal для %s", ip)
            return {"status": "error"}

        checked_at = int(time.time())
        self.cache.save_many({ip: report}, checked_at)
        return dict(report, checked_at=checked_at, status="ok")

    def check_ip(self, ip: str) -> dict:
        """Проверяет публичный IP. Отсутствие вердикта обозначается статусом."""
        try:
            address = ip_address(ip)
        except ValueError:
            return {"status": "invalid"}
        if not is_public(address):
            return {"status": "skipped"}

        # Кеш доступен и без ключа, и после исчерпания квоты.
        ip = str(address)
        return self.cache.get_many([ip]).get(ip) or self._request(ip)


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(description="Проверка IP через VirusTotal")
    parser.add_argument("ips", nargs="+", help="Публичные IP-адреса")
    args = parser.parse_args()
    client = VirusTotalClient(settings)
    for ip in dict.fromkeys(args.ips):
        result = client.check_ip(ip)
        if result["status"] == "invalid":
            logger.warning("Некорректный IP-адрес")
            continue
        logger.info("%s: %s", ip, json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(run(main))
