import csv
import json
import os
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from PIL import Image

from sentinel.config import ROOT, load_settings
from sentinel.reporting.command import main, save_report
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
        expected = {
            "risk_levels",
            "top_ips",
            "threat_types",
            "cvss_scores",
            "timeline",
            "dashboard",
        }
        self.assertEqual({p.stem for p in directory.glob("*.png")}, expected)
        for name in expected:
            with Image.open(directory / (name + ".png")) as image:
                self.assertEqual(
                    image.size, (2400, 1500) if name == "dashboard" else (1800, 1100)
                )
                image.verify()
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
            with self.assertRaises(SystemExit) as exc:
                self.invoke(
                    "--offline",
                    "--no-charts",
                    "--output",
                    str(output),
                    "--format",
                    fmt,
                    "--log",
                    str(self.root / "missing"),
                )
            self.assertEqual(exc.exception.code, 3)
            files = list(next(output.iterdir()).iterdir())
            self.assertEqual([p.name for p in files], ["report." + fmt])
            if fmt == "json":
                data = json.loads(files[0].read_text(encoding="utf-8"))
                self.assertEqual(data["sources"]["suricata"]["status"], "error")
                self.assertEqual(data["threats"], [])
        self.request.assert_not_called()

    def test_empty_and_corrupt_logs(self):
        log = self.root / "eve.json"
        log.touch()
        self.invoke("--offline", "--no-charts", "--log", str(log))
        log.write_bytes(b"bad json")
        with self.assertRaises(SystemExit) as exc:
            self.invoke("--offline", "--no-charts", "--log", str(log))
        self.assertEqual(exc.exception.code, 3)
        self.assertEqual(len(list(self.output.glob("*/report.json"))), 2)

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
            "sentinel.reporting.command.write_csv", side_effect=OSError
        ), self.assertRaises(OSError):
            save_report(report, self.output, "both")
        self.assertEqual(set(self.output.iterdir()), {a, b})

    def test_single_format_with_charts(self):
        with self.assertRaises(SystemExit) as exc:
            self.invoke(
                "--offline", "--format", "csv", "--log", str(self.root / "missing")
            )
        self.assertEqual(exc.exception.code, 3)
        folder = next(self.output.iterdir())
        self.assertTrue((folder / "report.csv").is_file())
        self.assertFalse((folder / "report.json").exists())
        self.assertEqual(len(list(folder.glob("*.png"))), 6)

    def test_chart_failure(self):
        with patch(
            "sentinel.reporting.charts.write_charts", side_effect=OSError
        ), self.assertRaises(SystemExit):
            self.invoke("--offline")
        self.assertFalse(list(self.output.iterdir()))

    def test_bad_output(self):
        self.output.touch()
        with self.assertRaises(SystemExit) as exc:
            self.invoke("--offline")
        self.assertEqual(exc.exception.code, 1)
