from __future__ import annotations

from collections import Counter
from typing import Iterable

import pandas as pd

from sentinel.analysis.detection.reputation import indicators


def api_stats(reports: Iterable[dict], requests: int) -> dict:
    """Число объектов и число HTTP-запросов различаются при пакетной проверке."""
    counts = Counter(r["status"] for r in reports)
    total = sum(counts.values())
    available = counts["cached"] + counts["ok"]
    if not total:
        status = "unused"
    elif counts["no_key"] == total:
        status = "disabled"
    elif available == 0:
        status = "error"
    elif available < total:
        status = "partial"
    elif counts["cached"] == total and not requests:
        status = "cached"
    else:
        status = "ok"
    return {
        "status": status,
        "api_requests": requests,
        "cache_hits": counts["cached"],
        "errors": total - available - counts["no_key"] - counts["limit"],
        "by_status": dict(counts),
    }


def source_stats(events: pd.DataFrame, vt_requests: int, vulners_requests: int) -> dict:
    """Считает повторные упоминания одного индикатора только один раз."""
    vt = {}
    cves = {}
    for row in events.to_dict("records"):
        for kind, key, report in indicators(row):
            vt[kind, key] = report
        cves.update(row.get("vulners", {}))
    kinds = Counter(kind for kind, _ in vt)
    return {
        "virustotal": {
            **api_stats(vt.values(), vt_requests),
            "unique_ips": kinds["ip"],
            "unique_domains": kinds["domain"],
            "unique_hashes": kinds["sha256"],
        },
        "vulners": {
            **api_stats(cves.values(), vulners_requests),
            "unique_cves": len(cves),
        },
    }
