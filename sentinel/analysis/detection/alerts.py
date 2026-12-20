from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

import pandas as pd

from sentinel.analysis.detection.model import Threat
from sentinel.analysis.detection.vulnerabilities import detect_vulnerabilities
from sentinel.config import Settings


def repeated_ranges(rows: list[dict], settings: Settings) -> dict[int, int]:
    """Возвращает границы серий с перекрывающимися окнами срабатываний."""
    duration = timedelta(seconds=settings.alert_window_seconds)
    ranges: dict[int, int] = {}
    left = 0
    start = end = -1
    for right, row in enumerate(rows):
        while row["timestamp"] - rows[left]["timestamp"] >= duration:
            left += 1
        if right - left + 1 >= settings.alert_repeat_threshold:
            if left > end:
                start = left
            end = right
            ranges[start] = end
    return ranges


def detect_alerts(events: pd.DataFrame, settings: Settings) -> list[Threat]:
    """Объединяет приоритет, повторы и уязвимости в одном обнаружении."""
    alerts = events.loc[events["event_type"] == "alert", :].sort_values("timestamp")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    # Повтор CVE учитывается и при смене сигнатуры у той же пары IP.
    history = defaultdict(deque)
    duration = timedelta(seconds=settings.alert_window_seconds)
    for row in alerts.to_dict("records"):
        sid = row.get("signature_id")
        key = (row["src_ip"], row["dest_ip"], int(sid) if pd.notna(sid) else None)
        row["counts"] = {}
        identifiers = [("cve", cve) for cve in row.get("cves", [])]
        if key[2] is not None:
            identifiers.append(("signature", key[2]))
        for identifier in identifiers:
            times = history[(key[:2], identifier)]
            while times and row["timestamp"] - times[0] >= duration:
                times.popleft()
            times.append(row["timestamp"])
            row["counts"][identifier] = len(times)
        groups[key].append(row)

    threats = []
    for (src, dest, sid), rows in groups.items():
        # Без идентификатора нельзя считать срабатывания одной сигнатурой.
        ranges = repeated_ranges(rows, settings) if sid is not None else {}
        index = 0
        while index < len(rows):
            last = ranges.get(index, index)
            batch = rows[index : last + 1]
            reasons = ["alert_repeat"] if index in ranges else []
            index = last + 1
            priorities = [
                int(r["severity"]) for r in batch if pd.notna(r.get("severity"))
            ]
            severity = min(priorities, default=None)
            if severity is not None and severity <= settings.alert_severity_threshold:
                reasons.append("alert_severity")

            peaks = {}
            reports = {}
            for row in batch:
                for identifier, count in row["counts"].items():
                    peaks[identifier] = max(peaks.get(identifier, 0), count)
                for cve in row.get("cves", []):
                    reports.setdefault(cve, {})
                reports.update(row.get("vulners", {}))
            findings = detect_vulnerabilities(reports, settings)
            for matches in findings.values():
                for reason in matches:
                    if reason not in reasons:
                        reasons.append(reason)
            if not reasons:
                continue
            threats.append(
                Threat(
                    kind="suricata_alert",
                    subject=batch[0]["signature"],
                    start=batch[0]["timestamp"],
                    end=batch[-1]["timestamp"],
                    src_ip=src,
                    dest_ip=dest,
                    event_count=len(batch),
                    reasons=reasons,
                    metrics={
                        "signature_id": sid,
                        "severity": severity,
                        "signature_peak": peaks.get(("signature", sid)),
                        "cve_peaks": {
                            cve: peaks.get(("cve", cve), 1) for cve in reports
                        },
                        "vulners": reports,
                        "cve_reasons": findings,
                    },
                )
            )
    return sorted(threats, key=lambda t: t.start)
