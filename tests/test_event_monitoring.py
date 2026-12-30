import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from soclab.core import normalize
from soclab.indexer import fetch_system_events
from soclab.reports import write_private_report


class EventMonitoringTests(unittest.TestCase):
    def test_auth_query_targets_system_events(self):
        hit = {"_id": "event-1", "_source": {
            "@timestamp": "2026-12-30T00:00:00Z", "host": {"hostname": "parrot"},
            "wazuh": {"agent": {"name": "parrot"}, "event": {"id": "unique"}},
            "event": {"action": "authentication-failure", "reason": "Failed password"},
            "source": {"ip": "192.0.2.10"}}}
        opener = Mock()
        opener.open.return_value = io.BytesIO(json.dumps({"hits": {"hits": [hit]}}).encode())
        env = {"WAZUH_INDEXER_URL": "https://localhost:9200",
               "WAZUH_INDEXER_USER": "reader", "WAZUH_INDEXER_PASSWORD": "example",
               "WAZUH_INDEX": "unrelated-index"}
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.build_opener", return_value=opener):
            events = fetch_system_events(25, auth_only=True)
        request = opener.open.call_args.args[0]
        self.assertIn("/wazuh-events-v5-system-activity/_search", request.full_url)
        self.assertEqual(json.loads(request.data)["query"],
                         {"terms": {"event.action": ["authentication-failure", "logged-in"]}})
        self.assertEqual(events[0]["event_id"], "unique")
        self.assertEqual(events[0]["source_ip"], "192.0.2.10")

    def test_host_hostname_fallback(self):
        self.assertEqual(normalize({"host": {"hostname": "parrot"}})["agent"], "parrot")

    def test_report_private_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            write_private_report(path, "evidence")
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                write_private_report(path, "replacement")
            self.assertEqual(path.read_text(), "evidence")


if __name__ == "__main__":
    unittest.main()
