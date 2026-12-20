import os
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import patch

from sentinel.analysis.detection.model import Threat
from sentinel.config import ROOT, load_settings
from sentinel.response.actions import respond


class ActionTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, clear=True):
            self.settings = load_settings(ROOT / ".env.example")
        now = datetime.now(timezone.utc)
        self.threat = Threat(
            "dns_anomaly",
            "10.0.0.1",
            now,
            now,
            [],
            risk_score=90,
            risk_level="critical",
        )

    def test_levels(self):
        for level, score, priority, notify, block in [
            ("low", 10, "INFO", False, False),
            ("medium", 20, "WARNING", False, False),
            ("high", 50, "WARNING", True, False),
            ("critical", 80, "CRITICAL", True, True),
        ]:
            with self.assertLogs("sentinel.response.actions") as logs:
                result = respond(
                    replace(self.threat, risk_level=level, risk_score=score),
                    self.settings,
                )
            self.assertEqual(logs.records[0].levelname, priority)
            self.assertEqual(result.notify, notify)
            self.assertEqual(bool(result.simulation), block)

    def test_simulations(self):
        for kind, action in (
            ("suricata_alert", "ограничение соединения"),
            ("ip_reputation", "блокировка IP"),
            ("domain_reputation", "блокировка домена"),
            ("sha256_reputation", "карантин файла"),
        ):
            with self.assertLogs("sentinel.response.actions"):
                self.assertEqual(
                    respond(replace(self.threat, kind=kind), self.settings).simulation,
                    action,
                )

    def test_custom_levels(self):
        with self.assertLogs("sentinel.response.actions"):
            result = respond(
                replace(self.threat, risk_level="medium", risk_score=30),
                replace(self.settings, notify_min_level="medium"),
            )
        self.assertTrue(result.notify)
        self.assertIsNone(result.simulation)

    def test_unscored(self):
        with self.assertRaises(ValueError):
            respond(replace(self.threat, risk_level=None), self.settings)
