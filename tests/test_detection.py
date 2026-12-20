import os
import unittest
from collections import Counter
from unittest.mock import Mock, patch

from sentinel.analysis.correlation import correlate_events
from sentinel.analysis.detection import detect_threats
from sentinel.config import ROOT, load_settings
from sentinel.sources.suricata import load_events
from sentinel.sources.virustotal import VirusTotalClient
from sentinel.sources.vulners import VulnersClient


class DetectionTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, clear=True):
            self.settings = load_settings(ROOT / ".env.example")
        self.events = load_events(ROOT / "data/eve.json")

    def test_local_rules(self):
        self.assertFalse(detect_threats(self.events.iloc[:0], self.settings))
        threats = detect_threats(self.events, self.settings)
        self.assertEqual(
            Counter(t.kind for t in threats), {"dns_anomaly": 7, "suricata_alert": 8}
        )

    def test_enrichment_without_duplicate_alerts(self):
        vt = Mock(spec=VirusTotalClient)
        vt.check_ip.return_value = {"status": "ok", "malicious": 0, "suspicious": 1}
        vt.check_domain.return_value = {
            "status": "cached",
            "malicious": 1,
            "suspicious": 0,
        }
        vt.check_hash.return_value = {"status": "not_found"}
        vulners = Mock(spec=VulnersClient)
        vulners.check_cves.return_value = {
            cve: {"status": "cached", "cvss": 7.5, "kev_status": "confirmed"}
            for cve in ("CVE-2014-0160", "CVE-2021-44228")
        }
        events = correlate_events(self.events, vt, vulners, domains=True, hashes=True)
        threats = detect_threats(events, self.settings)
        self.assertEqual(
            Counter(t.kind for t in threats), {"dns_anomaly": 7, "suricata_alert": 10}
        )
        self.assertEqual(sum("kev" in t.reasons for t in threats), 4)
        self.assertEqual([t.start for t in threats], sorted(t.start for t in threats))
