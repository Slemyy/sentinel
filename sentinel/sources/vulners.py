from __future__ import annotations

import argparse
import logging
import re
import time
from pathlib import Path
from typing import Iterable

import requests

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.sources.suricata import load_events
from sentinel.storage import ReportCache

logger = logging.getLogger("sentinel.sources.vulners")
API_URL = "https://vulners.com/api/v3/search/id/"
BATCH_SIZE = 100


def parse_document(document: dict) -> dict:
    """Извлекает CVSS из записи NVD, отличая заглушку от оценки 0."""
    if not isinstance(document, dict):
        return {"status": "error"}
    cvss = document.get("cvss")
    if not cvss:
        return {"status": "no_score"}
    if not isinstance(cvss, dict):
        return {"status": "error"}
    version = cvss.get("version")
    if not version or version == "NONE":
        return {"status": "no_score"}
    score = cvss.get("score")
    if type(score) not in (int, float) or not 0 <= score <= 10:
        return {"status": "error"}
    return {"status": "ok", "cvss": score, "version": str(version), "source": "NVD"}


class VulnersClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.cache = ReportCache(
            settings.cache_dir, "vulners", settings.vulners_cache_ttl_hours
        )
        self.remaining = settings.vulners_max_requests
        self.stop_reason = None

    def _request(self, batch: list[str]) -> dict:
        self.remaining -= 1
        try:
            response = requests.post(
                API_URL,
                headers={"X-Api-Key": self.settings.vulners_api_key},
                json={"id": [f"NVD:{cve}" for cve in batch], "fields": ["id", "cvss"]},
                timeout=self.settings.request_timeout,
                allow_redirects=False,
            )
        except requests.RequestException as error:
            logger.warning("Vulners: %s", type(error).__name__)
            return {}

        if response.status_code != 200:
            logger.warning("Vulners: HTTP %d", response.status_code)
            if response.status_code == 429:
                self.stop_reason = "rate_limited"
            elif response.status_code in (401, 403):
                self.stop_reason = "access_denied"
            return {}

        try:
            payload = response.json()
            documents = payload["data"]["documents"]
            if payload["result"] != "OK" or not isinstance(documents, dict):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            logger.warning("Некорректный ответ Vulners")
            return {}

        results = {}
        for cve in batch:
            key = f"NVD:{cve}"
            results[cve] = (
                parse_document(documents[key])
                if key in documents
                else {"status": "not_found"}
            )
        return results

    def check_cves(self, identifiers: Iterable[str]) -> dict:
        """Проверяет уникальные CVE и сохраняет отдельный результат для каждой."""
        ids = dict.fromkeys(item.strip().upper() for item in identifiers)
        valid = [key for key in ids if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", key)]
        results = self.cache.get_many(valid)
        pending = [key for key in valid if key not in results]

        for start in range(0, len(pending), BATCH_SIZE):
            batch = pending[start : start + BATCH_SIZE]
            if not self.settings.vulners_api_key:
                self.stop_reason = "no_key"
            if self.stop_reason or not self.remaining:
                for cve in pending[start:]:
                    results[cve] = {"status": self.stop_reason or "limit"}
                break

            reports = self._request(batch)
            checked_at = int(time.time())
            successful = {}
            for cve in batch:
                report = reports.get(cve, {"status": self.stop_reason or "error"})
                if report["status"] == "ok":
                    successful[cve] = report
                    report = dict(report, checked_at=checked_at)
                results[cve] = report
            self.cache.save_many(successful, checked_at)

        return {key: results.get(key, {"status": "invalid"}) for key in ids}


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(description="Получение CVSS через Vulners")
    parser.add_argument("cves", nargs="*", help="Идентификаторы CVE")
    parser.add_argument("--log", type=Path, help="Путь к журналу Suricata")
    args = parser.parse_args()
    if args.cves and args.log:
        parser.error("Укажите либо CVE, либо --log")
    ids = args.cves
    if not ids:
        events = load_events(args.log or settings.suricata_log_path)
        ids = events["cves"].explode().dropna().tolist()
    if not ids:
        logger.info("В журнале нет CVE")
        return
    for cve, result in VulnersClient(settings).check_cves(ids).items():
        if result["status"] == "invalid":
            logger.warning("Некорректный идентификатор CVE")
            continue
        logger.info(
            "%s | Vulners: %s | CVSS %s: %s",
            cve,
            result["status"],
            result.get("version", "—"),
            result.get("cvss", "—"),
        )


if __name__ == "__main__":
    raise SystemExit(run(main))
