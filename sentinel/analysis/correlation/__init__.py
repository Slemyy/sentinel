"""Сопоставление событий Suricata с ответами VirusTotal и Vulners."""

from __future__ import annotations

import pandas as pd

from sentinel.analysis.correlation.cve import correlate_cves
from sentinel.analysis.correlation.domain import correlate_domains
from sentinel.analysis.correlation.file import correlate_files
from sentinel.analysis.correlation.ip import correlate_ips
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient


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
