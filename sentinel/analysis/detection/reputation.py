from __future__ import annotations

import logging
from datetime import timedelta

import pandas as pd

from sentinel.analysis.detection.model import Threat
from sentinel.config import Settings
from sentinel.logger import detail

logger = logging.getLogger(__name__)


def indicators(row: dict):
    """Возвращает только те объекты, для которых запускали проверку."""
    for side in ("src", "dest"):
        report = row.get(f"{side}_vt")
        if isinstance(report, dict):
            yield "ip", row[f"{side}_ip"], report
    if isinstance(row.get("file_vt"), dict):
        yield "sha256", row["sha256"], row["file_vt"]
    domains = row.get("domain_vt")
    if isinstance(domains, dict):
        for name, report in domains.items():
            yield "domain", name, report


def detect_reputation(events: pd.DataFrame, settings: Settings) -> list[Threat]:
    """Разделяет эпизоды по времени с последнего появления каждого объекта."""
    gap = timedelta(seconds=settings.reputation_episode_seconds)
    latest: dict[tuple[str, str], Threat] = {}
    threats = []
    observed = set()
    for row in events.sort_values("timestamp").to_dict("records"):
        seen = set()
        for kind, subject, report in indicators(row):
            key = (kind, subject)
            if key in seen or report.get("status") not in ("ok", "cached"):
                continue
            seen.add(key)
            malicious = report.get("malicious")
            suspicious = report.get("suspicious")
            reasons = []
            if malicious is not None and malicious >= settings.vt_malicious_threshold:
                reasons.append("vt_malicious")
            if (
                suspicious is not None
                and suspicious >= settings.vt_suspicious_threshold
            ):
                reasons.append("vt_suspicious")
            if not reasons:
                if (malicious or suspicious) and key not in observed:
                    detail(
                        logger,
                        "VirusTotal | %s | ниже порога: malicious=%s, suspicious=%s",
                        subject,
                        malicious,
                        suspicious,
                    )
                    observed.add(key)
                continue

            now = row["timestamp"]
            previous = latest.get(key)
            if previous is not None and now - previous.end < gap:
                previous.event_count += 1
                previous.end = now
            else:
                episode = Threat(
                    kind=f"{kind}_reputation",
                    subject=subject,
                    start=now,
                    end=now,
                    reasons=reasons,
                    metrics={"malicious": malicious, "suspicious": suspicious},
                )
                latest[key] = episode
                threats.append(episode)
    return threats
