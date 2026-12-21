from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import timedelta

import pandas as pd

from sentinel.analysis.detection import detect_threats
from sentinel.analysis.risk.levels import load_weights
from sentinel.analysis.risk.scoring import score_threats
from sentinel.config import Settings
from sentinel.response.history import fingerprint
from sentinel.sources.suricata import COLUMNS, parse_event

logger = logging.getLogger(__name__)


class Window:
    """События отчётного периода и контекст незавершённых окон."""

    def __init__(self, settings: Settings, context: list):
        self.settings = settings
        self.weights = load_weights(settings.risk_weights_path)
        self.rows: list[dict] = [
            dict(row, timestamp=pd.Timestamp(row["timestamp"])) for row in context
        ]
        self.first = len(self.rows)
        self.total = self.invalid = 0
        self.baseline = {fingerprint(t): t for t in self.analyze()} if self.rows else {}

    def add(self, lines: list[bytes]):
        for line in lines:
            if not line.strip():
                continue
            self.total += 1
            try:
                row = parse_event(json.loads(line))
            except (TypeError, ValueError, KeyError, OverflowError, RecursionError):
                self.invalid += 1
                logger.warning("Повреждённая строка EVE пропущена")
                continue
            if row:
                self.rows.append(dict(row, vulners={}))

    def stats(self) -> dict:
        counts = Counter(row["event_type"] for row in self.rows[self.first :])
        processed = sum(counts.values())
        status = "ok"
        if self.invalid:
            status = "partial" if processed else "error"
        return {
            "status": status,
            "total_events": self.total,
            "processed_events": processed,
            "invalid_events": self.invalid,
            "ignored_events": self.total - processed - self.invalid,
            "dns": counts["dns"],
            "alerts": counts["alert"],
            "fileinfo": counts["fileinfo"],
        }

    def frame(self, start: int = 0) -> pd.DataFrame:
        return (
            pd.DataFrame(self.rows[start:])
            if start < len(self.rows)
            else pd.DataFrame(columns=COLUMNS)
        )

    def analyze(self):
        threats = detect_threats(self.frame(), self.settings)
        return score_threats(threats, self.settings, self.weights)

    def changes(self):
        return [t for t in self.analyze() if self.baseline.get(fingerprint(t)) != t]

    def context(self) -> list:
        if not self.rows:
            return []
        s = self.settings
        seconds = max(
            s.dns_window_seconds + s.dns_episode_window_seconds,
            s.alert_window_seconds,
            s.reputation_episode_seconds,
        )
        cutoff = max(r["timestamp"] for r in self.rows) - timedelta(seconds=seconds)
        # Не отрезаем начало продолжающегося эпизода при смене отчёта.
        for threat in self.analyze():
            if threat.end >= cutoff:
                cutoff = min(cutoff, threat.start)
        return [
            dict(row, timestamp=row["timestamp"].isoformat())
            for row in self.rows
            if row["timestamp"] >= cutoff
        ]
