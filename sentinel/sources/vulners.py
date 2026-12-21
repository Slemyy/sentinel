from __future__ import annotations

import argparse
import logging
import re
import time
from datetime import date
from pathlib import Path
from typing import Iterable

import requests

from sentinel.cli import run
from sentinel.config import Settings
from sentinel.logger import detail
from sentinel.sources.suricata import load_events
from sentinel.storage import ReportCache

logger = logging.getLogger("sentinel.sources.vulners")
API_URL = "https://vulners.com/api/v3/search/id/"
# На каждую CVE запрашиваем две записи из лимита в 100 идентификаторов.
BATCH_SIZE = 50


def valid_score(value, maximum: int) -> bool:
    return type(value) in (int, float) and 0 <= value <= maximum


def valid_cached_report(report: dict) -> bool:
    # Старые записи могут содержать только CVSS.
    if not valid_score(report.get("cvss"), 10):
        return False
    if "kev_status" in report and report["kev_status"] not in (
        "confirmed",
        "not_returned",
        "unknown",
    ):
        return False
    if "epss" not in report:
        return "epss_date" not in report
    if not valid_score(report["epss"], 1):
        return False
    try:
        date.fromisoformat(report.get("epss_date", ""))
    except (TypeError, ValueError):
        return False
    return True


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
    if not valid_score(score, 10):
        return {"status": "error"}
    return {"status": "ok", "cvss": score, "version": str(version), "source": "NVD"}


def extract_epss(cve: str, document: dict) -> dict:
    """Выбирает последнюю корректную оценку именно для указанной CVE."""
    entries = document.get("epss")
    if not isinstance(entries, list):
        return {}
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("cve") != cve:
            continue
        score = entry.get("epss")
        if not valid_score(score, 1):
            continue
        try:
            day = date.fromisoformat(entry["date"]).isoformat()
        except (KeyError, TypeError, ValueError):
            continue
        if day > result.get("epss_date", ""):
            result = {"epss": score, "epss_date": day}
    return result


def parse_cve(cve: str, documents: dict) -> dict:
    """Сопоставляет данные NVD и запись каталога CISA KEV."""
    nvd = documents.get(f"NVD:{cve}")
    result = parse_document(nvd) if nvd is not None else {"status": "not_found"}
    kev_id = f"CISA-KEV-{cve}"
    kev = documents.get(kev_id)
    if isinstance(nvd, dict):
        result.update(extract_epss(cve, nvd))
    if kev_id not in documents:
        result["kev_status"] = "not_returned"
    elif (
        isinstance(kev, dict)
        and kev.get("id") == kev_id
        and kev.get("type") == "cisa_kev"
    ):
        result["kev_status"] = "confirmed"
        if "epss" not in result:
            result.update(extract_epss(cve, kev))
    else:
        result["kev_status"] = "unknown"
    return result


def log_report(cve: str, report: dict) -> None:
    epss = report.get("epss")
    detail(
        logger,
        "%s | Vulners: %s | CVSS: %s | EPSS: %s | KEV: %s",
        cve,
        report["status"],
        report.get("cvss", "—"),
        f"{epss:.3%} ({report['epss_date']})" if epss is not None else "—",
        report.get("kev_status", "unknown"),
    )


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
                json={
                    "id": [
                        key
                        for cve in batch
                        for key in (f"NVD:{cve}", f"CISA-KEV-{cve}")
                    ],
                    "fields": ["id", "type", "cvss", "epss"],
                },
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

        return {cve: parse_cve(cve, documents) for cve in batch}

    def check_cves(self, identifiers: Iterable[str]) -> dict:
        """Проверяет уникальные CVE и сохраняет отдельный результат для каждой."""
        ids = dict.fromkeys(item.strip().upper() for item in identifiers)
        valid = [key for key in ids if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", key)]
        results = self.cache.get_many(valid, validate=valid_cached_report)
        # Старые записи с одним CVSS остаются запасным вариантом при сбое API.
        pending = [key for key in valid if "kev_status" not in results.get(key, {})]

        for start in range(0, len(pending), BATCH_SIZE):
            batch = pending[start : start + BATCH_SIZE]
            if not self.settings.vulners_api_key:
                self.stop_reason = "no_key"
            if self.stop_reason or not self.remaining:
                for cve in pending[start:]:
                    results.setdefault(cve, {"status": self.stop_reason or "limit"})
                break

            reports = self._request(batch)
            checked_at = int(time.time())
            successful = {}
            for cve in batch:
                report = reports.get(cve, {"status": self.stop_reason or "error"})
                if report["status"] == "ok":
                    successful[cve] = report
                    report = dict(report, checked_at=checked_at)
                elif cve in results:
                    report = {**report, **results[cve]}
                results[cve] = report
            self.cache.save_many(successful, checked_at)

        return {key: results.get(key, {"status": "invalid"}) for key in ids}


def main(settings: Settings) -> None:
    parser = argparse.ArgumentParser(
        description="Получение CVSS, EPSS и CISA KEV через Vulners"
    )
    parser.add_argument("cves", nargs="*", help="Идентификаторы CVE")
    parser.add_argument("--log", type=Path, help="Путь к журналу Suricata")
    args = parser.parse_args()
    if args.cves and args.log:
        parser.error("Укажите либо CVE, либо --log")
    ids = args.cves
    if not ids:
        events = load_events(args.log or settings.suricata_log_path)
        ids = events.explode("cves")["cves"].dropna().tolist()
    if not ids:
        logger.info("В журнале нет CVE")
        return
    for cve, result in VulnersClient(settings).check_cves(ids).items():
        if result["status"] == "invalid":
            logger.warning("Некорректный идентификатор CVE")
            continue
        log_report(cve, result)


if __name__ == "__main__":
    raise SystemExit(run(main))
