import os
import unittest
from unittest.mock import patch

from sentinel.analysis.detection import detect_threats
from sentinel.analysis.risk.scoring import score_threats
from sentinel.config import ROOT, load_settings
from sentinel.sources.suricata import load_events


class ScoringTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, clear=True):
            self.settings = load_settings(ROOT / ".env.example")
        self.threats = detect_threats(
            load_events(ROOT / "data/eve.json"), self.settings
        )
        self.alert = next(t for t in self.threats if t.kind == "suricata_alert")

    def test_local_sample(self):
        scored = score_threats(self.threats, self.settings)
        self.assertEqual(
            [x.risk_score for x in scored if x.kind == "dns_anomaly"],
            [51, 50, 49, 17.5, 18, 19, 28],
        )
        self.assertTrue(all(x.risk_score is None for x in self.threats))
        self.assertTrue(
            all(x.missing_factors for x in scored if x.metrics.get("vulners"))
        )

    def test_sample_repeated_signatures(self):
        scored = score_threats(self.threats, self.settings)
        repeats = [x for x in scored if "alert_repeat" in x.reasons]
        self.assertEqual(
            {x.event_count: (x.risk_score, x.risk_level) for x in repeats},
            {5: (37.8, "medium"), 7: (46.7, "medium")},
        )
        self.assertFalse(any(x.missing_factors for x in repeats))

    def test_separate_cve_scores(self):
        self.alert.metrics.update(
            vulners={
                "A": {"cvss": 10, "epss": 0.1},
                "B": {"cvss": 5, "epss": 1, "kev_status": "confirmed"},
            },
            cve_peaks={"A": 1, "B": 1},
        )
        result = score_threats([self.alert], self.settings)[0]
        self.assertEqual(result.risk_source, "B")
        self.assertEqual(result.risk_score, 65)
        self.assertEqual(sum(result.risk_factors.values()), 65)
        self.assertEqual(result.missing_factors, ["A.kev"])

    def test_signature_wins_if_data_missing(self):
        result = score_threats([self.alert], self.settings)[0]
        self.assertEqual(result.risk_source, "alert")
        self.assertEqual(result.risk_score, 60)
        self.assertEqual(result.risk_level, "high")

    def test_round_before_classification(self):
        self.alert.metrics.update(
            vulners={"X": {"cvss": 10, "epss": 0.598, "kev_status": "confirmed"}},
            cve_peaks={"X": 1},
        )
        result = score_threats([self.alert], self.settings)[0]
        self.assertEqual(result.risk_score, 80)
        self.assertEqual(result.risk_level, "critical")
