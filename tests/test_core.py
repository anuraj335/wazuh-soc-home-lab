import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from soclab.core import normalize, read_jsonl, redact, report, summarize
from soclab.indexer import fetch_alerts

ROOT = Path(__file__).resolve().parents[1]


class CoreTests(unittest.TestCase):
    def test_fixture(self):
        alerts = list(read_jsonl(ROOT / "fixtures/alerts.jsonl"))
        self.assertEqual(summarize(alerts)["high_priority"], 1)
        self.assertIn("demo-2", report(alerts))

    def test_v5_fields(self):
        hit = {"_id": "abc", "_source": {"@timestamp": "2026-01-01T00:00:00Z",
               "wazuh": {"rule": {"id": "uuid", "title": "Failed login", "level": "high"},
                         "agent": {"name": "parrot"}}, "source": {"ip": "192.0.2.1"}}}
        a = normalize(hit)
        self.assertEqual((a["id"], a["level"], a["agent"], a["description"]),
                         ("abc", 12, "parrot", "Failed login"))

    def test_redaction(self):
        self.assertNotIn("hunter2", redact("password=hunter2"))
        self.assertNotIn("abc123", redact("Bearer abc123"))

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad"
            path.write_text("not json\n")
            with self.assertRaises(ValueError):
                list(read_jsonl(path))
            path.write_text("[]\n")
            with self.assertRaises(ValueError):
                list(read_jsonl(path))

    def test_insecure_url_rejected(self):
        with patch.dict("os.environ", {"WAZUH_INDEXER_URL": "http://localhost:9200"}):
            with self.assertRaises(ValueError):
                fetch_alerts()

    def test_credentials_in_url_rejected(self):
        with patch.dict("os.environ", {"WAZUH_INDEXER_URL": "https://user:pass@localhost:9200"}):
            with self.assertRaises(ValueError):
                fetch_alerts()


if __name__ == "__main__":
    unittest.main()
