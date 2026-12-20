from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Threat:
    """Одно обнаружение со всеми причинами срабатывания и исходными показателями."""

    kind: str
    subject: str
    start: datetime
    end: datetime
    reasons: list[str]
    event_count: int = 1
    src_ip: str | None = None
    dest_ip: str | None = None
    metrics: dict = field(default_factory=dict)
    risk_score: float | None = None
    risk_level: str | None = None
    risk_source: str | None = None
    risk_factors: dict[str, float] = field(default_factory=dict)
    missing_factors: list[str] = field(default_factory=list)
