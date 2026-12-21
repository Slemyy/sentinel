from __future__ import annotations

import argparse
import json
import logging
import re
import time
from ipaddress import ip_address

import requests

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.storage import ReportCache

logger = logging.getLogger("sentinel.sources.virustotal")
API_URL = "https://www.virustotal.com/api/v3"
VERDICTS = ("malicious", "suspicious", "harmless", "undetected")


def is_public(address) -> bool:
    """Разрешает проверку только глобальных адресов без локальной зоны."""
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and "%" not in str(address)
    )


def normalize_domain(name: str) -> str | None:
    """Приводит DNS-имя к ASCII и отсекает внутренние и учебные зоны."""
    if not isinstance(name, str):
        return None
    try:
        domain = name.strip().encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if domain.endswith("."):
        domain = domain[:-1]
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit():
        return None
    if any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        return None
    if labels[-1] in {
        "localhost",
        "local",
        "lan",
        "internal",
        "corp",
        "home",
        "test",
        "example",
        "invalid",
        "arpa",
        "onion",
    }:
        return None
    if ".".join(labels[-2:]) in {"example.com", "example.net", "example.org"}:
        return None
    return domain


def valid_verdicts(report: dict) -> bool:
    return all(type(report.get(key)) is int and report[key] >= 0 for key in VERDICTS)


def parse_report(payload: dict) -> dict:
    """Извлекает статистику последнего анализа и сведения о сети."""
    attributes = payload["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    report = {name: stats[name] for name in VERDICTS}
    if not valid_verdicts(report):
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
        self.domain_cache = ReportCache(
            settings.cache_dir, "domains", settings.virustotal_cache_ttl_hours
        )
        self.file_cache = ReportCache(
            settings.cache_dir, "files", settings.virustotal_cache_ttl_hours
        )
        self.remaining = settings.virustotal_max_requests
        self.next_request = 0.0
        self.stop_reason = None

    def _lookup(self, endpoint: str, key: str, cache: ReportCache) -> dict:
        # Все типы запросов используют общий интервал и бюджет клиента.
        cached = cache.get_many([key], validate=valid_verdicts).get(key)
        if cached:
            return cached
        if not self.settings.virustotal_api_key:
            return {"status": "no_key"}
        if self.stop_reason:
            return {"status": self.stop_reason}
        if not self.remaining:
            return {"status": "limit"}

        # Каждая попытка расходует локальный лимит, включая тайм-ауты.
        delay = self.next_request - time.monotonic()
        if delay > 0:
            logger.info("VirusTotal | До следующего запроса %.1f с", delay)
            time.sleep(delay)
        self.next_request = time.monotonic() + self.settings.virustotal_request_interval
        self.remaining -= 1
        try:
            response = requests.get(
                f"{API_URL}/{endpoint}/{key}",
                headers={"x-apikey": self.settings.virustotal_api_key},
                timeout=self.settings.request_timeout,
                allow_redirects=False,
            )
        except requests.RequestException as error:
            logger.warning("VirusTotal, %s: %s", endpoint, type(error).__name__)
            return {"status": "error"}

        code = response.status_code
        if code != 200:
            logger.warning("VirusTotal, %s: HTTP %d", endpoint, code)
            if code in (401, 403, 429):
                self.stop_reason = "rate_limited" if code == 429 else "access_denied"
            return {
                "status": self.stop_reason or ("not_found" if code == 404 else "error")
            }

        try:
            report = parse_report(response.json())
        except (ValueError, KeyError, TypeError):
            logger.warning("Некорректный ответ VirusTotal для %s", endpoint)
            return {"status": "error"}

        checked_at = int(time.time())
        cache.save_many({key: report}, checked_at)
        return dict(report, checked_at=checked_at, status="ok")

    def check_ip(self, ip: str) -> dict:
        """Проверяет публичный IP. Отсутствие вердикта обозначается статусом."""
        try:
            address = ip_address(ip)
        except ValueError:
            return {"status": "invalid"}
        if not is_public(address):
            return {"status": "skipped"}

        return self._lookup("ip_addresses", str(address), self.cache)

    def check_domain(self, name: str) -> dict:
        domain = normalize_domain(name)
        if not domain:
            return {"status": "skipped"}
        return self._lookup("domains", domain, self.domain_cache)

    def check_hash(self, digest: str) -> dict:
        """Запрашивает существующий отчёт, не загружая файл."""
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            return {"status": "invalid"}
        return self._lookup("files", digest.lower(), self.file_cache)


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(description="Проверка репутации через VirusTotal")
    parser.add_argument("ips", nargs="*", help="Публичные IP-адреса")
    parser.add_argument("--domain", action="append", default=[], help="Домен")
    parser.add_argument("--sha256", action="append", default=[], help="SHA-256 файла")
    args = parser.parse_args()
    if not (args.ips or args.domain or args.sha256):
        parser.error("Укажите IP, --domain или --sha256")
    client = VirusTotalClient(settings)
    for values, check in (
        (args.ips, client.check_ip),
        (args.domain, client.check_domain),
        (args.sha256, client.check_hash),
    ):
        for value in dict.fromkeys(values):
            result = check(value)
            if result["status"] in ("invalid", "skipped"):
                logger.warning("Значение пропущено: %s", result["status"])
                continue
            logger.info("%s: %s", value, json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(run(main))
