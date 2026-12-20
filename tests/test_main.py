import json
import os
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import requests

from sentinel.config import ROOT, load_settings
from sentinel.reporting.command import main


class MainTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        with patch.dict(os.environ, clear=True):
            self.settings = replace(
                load_settings(ROOT / ".env.example"),
                cache_dir=self.root / "cache",
                report_dir=self.root / "reports",
                virustotal_api_key="test-vt",
                vulners_api_key="test-vulners",
            )

    def test_module_offline(self):
        env = {
            **os.environ,
            "LOG_DIR": str(self.root / "logs"),
            "CACHE_DIR": str(self.root / "cache"),
            "VIRUSTOTAL_API_KEY": "",
            "VULNERS_API_KEY": "",
            "TELEGRAM_BOT_TOKEN": "",
            "TELEGRAM_CHAT_ID": "",
        }
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinel",
                "--offline",
                "--no-charts",
                "--log",
                "data/eve.json",
                "--format",
                "json",
                "--output",
                str(self.root),
                "--cvss-threshold",
                "8.5",
            ],
            check=False,
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        path = next(self.root.glob("*/report.json"))
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["metadata"]["cvss_threshold"], 8.5)
        self.assertEqual(data["sources"]["suricata"]["processed_events"], 257)
        self.assertEqual(data["sources"]["virustotal"]["api_requests"], 0)
        self.assertEqual(list(path.parent.iterdir()), [path])

    @patch("requests.sessions.Session.request")
    def test_invalid_args_before_network(self, network):
        for args in (
            ["--cvss-threshold", "nan"],
            ["--cvss-threshold", "11"],
            ["--cvss-threshold", "abc"],
            ["--tel"],
        ):
            with patch("sys.argv", ["sentinel", *args]), patch(
                "sys.stderr"
            ), self.assertRaises(SystemExit) as exc:
                main(self.settings)
            self.assertEqual(exc.exception.code, 2)
        network.assert_not_called()

    def run_sample(self, threshold):
        log = self.root / "sample.json"
        event = {
            "timestamp": "2026-12-17T10:00:00+0700",
            "event_type": "alert",
            "src_ip": "10.0.0.1",
            "dest_ip": "1.1.1.1",
            "alert": {
                "signature": "TEST TLS",
                "severity": 2,
                "signature_id": 123,
                "metadata": {"cve": ["CVE-2014-0160"]},
            },
        }
        log.write_text("bad json\n" + json.dumps(event) + "\n", encoding="utf-8")
        output = self.root / str(threshold)
        with patch(
            "sys.argv",
            [
                "sentinel",
                "--log",
                str(log),
                "--cvss-threshold",
                str(threshold),
                "--output",
                str(output),
                "--no-charts",
            ],
        ), self.assertLogs("sentinel"):
            main(self.settings)
        return json.loads(
            next(output.glob("*/report.json")).read_text(encoding="utf-8")
        )

    @patch("requests.sessions.Session.request")
    def test_sources_cache_and_threshold(self, network):
        vt = Mock(status_code=200)
        vt.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 10,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0,
                    }
                }
            }
        }
        vulners = Mock(status_code=200)
        vulners.json.return_value = {
            "result": "OK",
            "data": {
                "documents": {
                    "NVD:CVE-2014-0160": {"cvss": {"version": "3.1", "score": 7.5}}
                }
            },
        }
        network.side_effect = [vt, vulners]
        first = self.run_sample(7.5)
        self.assertEqual(first["sources"]["suricata"]["invalid_events"], 1)
        self.assertEqual(first["summary"]["total_threats"], 2)
        self.assertEqual(first["response"]["simulated_actions"], 1)
        second = self.run_sample(8)
        self.assertEqual(second["summary"]["total_threats"], 1)
        self.assertEqual(second["threats"][0]["type"], "ip_reputation")
        for source in ("virustotal", "vulners"):
            self.assertEqual(first["sources"][source]["api_requests"], 1)
            self.assertEqual(second["sources"][source]["cache_hits"], 1)
        self.assertEqual(network.call_count, 2)

    @patch("requests.sessions.Session.request")
    def test_partial_outage(self, network):
        network.side_effect = [requests.Timeout(), Mock(status_code=429)]
        report = self.run_sample(7)
        for source in ("virustotal", "vulners"):
            self.assertEqual(report["sources"][source]["status"], "error")
        self.assertEqual(report["threats"], [])
