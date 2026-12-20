import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sentinel.analysis.risk.levels import load_weights, risk_level
from sentinel.config import ROOT, load_settings


class LevelTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, clear=True):
            self.settings = load_settings(ROOT / ".env.example")

    def test_boundaries(self):
        levels = [
            risk_level(n, self.settings) for n in (0, 19.9, 20, 49.9, 50, 79.9, 80, 100)
        ]
        self.assertEqual(
            levels,
            ["low", "low", "medium", "medium", "high", "high", "critical", "critical"],
        )

    def test_invalid_weights(self):
        weights = json.loads(self.settings.risk_weights_path.read_text())
        with TemporaryDirectory() as folder:
            path = Path(folder) / "risk.json"
            with self.assertRaises(ValueError):
                load_weights(path)
            for value in (49, -1, True, "50", None):
                weights["dns"]["frequency"] = value
                path.write_text(json.dumps(weights))
                with self.assertRaises(ValueError):
                    load_weights(path)
