import csv
import json
import os
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sentinel.config import ROOT, load_settings
from sentinel.reporting.__main__ import main, save_report
from sentinel.reporting.model import Report
from sentinel.sources.suricata import load_events


class ReportCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "reports"
        with patch.dict(os.environ, clear=True):
            self.settings = replace(
                load_settings(ROOT / ".env.example"),
                cache_dir=self.root / "cache",
                report_dir=self.output,
            )
        network = patch("requests.sessions.Session.request")
        self.request = network.start()
        self.addCleanup(network.stop)

    def invoke(self, *args):
        with patch("sys.argv", ["reporting", *args]), self.assertLogs(
            "sentinel", level="INFO"
        ):
            main(self.settings)

    @patch("sentinel.analysis.detection.command.load_events", wraps=load_events)
    def test_both_one_pass(self, load):
        self.invoke("--offline", "--domains", "--hashes")
        load.assert_called_once()
        self.request.assert_not_called()
        directory = next(self.output.iterdir())
        report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
        with (directory / "report.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            rows = list(csv.DictReader(stream, delimiter=";"))
        self.assertEqual(len(rows), 15)
        self.assertEqual(
            [(r["id"], float(r["risk_score"]), r["telegram_status"]) for r in rows],
            [
                (t["id"], t["risk"]["score"], t["response"]["telegram_status"])
                for t in report["threats"]
            ],
        )

    def test_formats_and_missing_log(self):
        for fmt in ("json", "csv"):
            output = self.root / fmt
            self.invoke(
                "--offline",
                "--output",
                str(output),
                "--format",
                fmt,
                "--log",
                str(self.root / "missing"),
            )
            files = list(next(output.iterdir()).iterdir())
            self.assertEqual([p.name for p in files], ["report." + fmt])
            if fmt == "json":
                data = json.loads(files[0].read_text(encoding="utf-8"))
                self.assertEqual(data["sources"]["suricata"]["status"], "error")
                self.assertEqual(data["threats"], [])
        self.request.assert_not_called()

    def test_telegram_status(self):
        self.settings = replace(
            self.settings,
            telegram_bot_token="hidden",
            telegram_chat_id="1",
            telegram_emoji_set="",
        )
        self.request.return_value.status_code = 200
        self.request.return_value.json.return_value = {
            "ok": True,
            "result": {"message_id": 12},
        }
        self.invoke("--telegram")
        self.request.assert_called_once()
        data = json.loads(
            next(self.output.glob("*/report.json")).read_text(encoding="utf-8")
        )
        self.assertEqual(data["response"]["telegram"]["sent"], 8)
        self.assertEqual(data["response"]["telegram"]["messages_sent"], 1)

    def test_collision_and_partial_failure(self):
        report = Report({"generated_at": "2026-12-17T01:02:03Z"}, {}, {}, {}, [])
        a = save_report(report, self.output, "both")
        b = save_report(report, self.output, "both")
        self.assertEqual(b.name, a.name + "_1")
        with patch(
            "sentinel.reporting.__main__.write_csv", side_effect=OSError
        ), self.assertRaises(OSError):
            save_report(report, self.output, "both")
        self.assertEqual(set(self.output.iterdir()), {a, b})

    def test_bad_output(self):
        self.output.touch()
        with self.assertRaises(SystemExit) as exc:
            self.invoke("--offline")
        self.assertEqual(exc.exception.code, 1)
