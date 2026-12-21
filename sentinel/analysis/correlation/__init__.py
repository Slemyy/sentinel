"""Сопоставление событий Suricata с ответами VirusTotal и Vulners."""

from __future__ import annotations

import logging

import pandas as pd

from sentinel.analysis.correlation.cve import correlate_cves
from sentinel.analysis.correlation.domain import correlate_domains, domain_groups
from sentinel.analysis.correlation.file import correlate_files, file_hashes
from sentinel.analysis.correlation.ip import correlate_ips, public_ips
from sentinel.logger import detail
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient

logger = logging.getLogger(__name__)


def correlate_events(
    events: pd.DataFrame,
    client: VirusTotalClient,
    vulners: VulnersClient | None = None,
    *,
    domains: bool = False,
    hashes: bool = False,
) -> pd.DataFrame:
    """Сохраняет одну строку на событие при проверке нескольких источников."""
    ips = public_ips(events)
    files = file_hashes(events) if hashes else []
    groups, names = domain_groups(events) if domains else ([], [])
    total = len(ips) + len(files) + len(names)

    # Считаем уникальные объекты, включая результаты из SQLite.
    def progress(pairs, offset):
        for index, (key, count) in enumerate(pairs, offset + 1):
            detail(logger, "VirusTotal | Проверка %d/%d | %s", index, total, key)
            yield key, count

    result = correlate_ips(events, client, progress(ips, 0))
    # Сначала проверяем IP и файлы, чтобы DNS не израсходовал весь лимит.
    if hashes:
        result = correlate_files(result, client, progress(files, len(ips)))
    if domains:
        result = correlate_domains(
            result, client, groups, progress(names, len(ips) + len(files))
        )
    if vulners is not None:
        result = correlate_cves(result, vulners)
    return result
