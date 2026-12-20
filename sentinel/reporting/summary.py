from __future__ import annotations

from collections import Counter
from statistics import mean, median

from sentinel.config import RISK_LEVELS
from sentinel.response.actions import ACTIONS, Response

STATUSES = (
    "not_required",
    "disabled",
    "preview",
    "sent",
    "duplicate",
    "failed",
    "unconfirmed",
    "skipped",
)


def threat_summary(items: list[Response]) -> dict:
    levels = Counter(r.threat.risk_level for r in items)
    kinds = Counter(r.threat.kind for r in items)
    scores = [r.threat.risk_score for r in items if r.threat.risk_score is not None]
    return {
        "total_threats": len(items),
        "by_risk_level": {level: levels[level] for level in RISK_LEVELS},
        "by_type": {kind: kinds[kind] for kind in ACTIONS},
        "max_risk_score": max(scores, default=None),
        "mean_risk_score": round(mean(scores), 2) if scores else None,
        "median_risk_score": median(scores) if scores else None,
    }


def response_summary(items: list[Response]) -> dict:
    statuses = Counter(r.notification.status for r in items)
    # Несколько угроз могут входить в одно сообщение.
    parts = {
        r.notification.message_part for r in items if r.notification.status == "sent"
    }
    return {
        "logged": len(items),
        "simulated_actions": sum(r.simulation is not None for r in items),
        "telegram": {
            "eligible": sum(r.notify for r in items),
            **{
                "duplicates" if status == "duplicate" else status: statuses[status]
                for status in STATUSES
            },
            "messages_sent": len(parts),
        },
    }
