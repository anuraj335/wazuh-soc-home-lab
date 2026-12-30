import io
import json
import os
import unittest
from unittest.mock import Mock, patch

from soclab.ai import explain
from soclab.core import correlate_auth, report
from soclab.indexer import fetch_alerts


def auth(action, minute, agent="host", ip="192.0.2.1"):
    return {"id": str(minute), "timestamp": f"2026-12-30T00:{minute:02d}:00Z",
            "agent": agent, "source_ip": ip, "action": action, "level": 8,
            "description": "authentication", "rule_id": "test", "username": "labuser"}


class CorrelationTests(unittest.TestCase):
    def test_sequence_and_report(self):
        events = [auth("authentication-failure", n) for n in range(5)]
        events.append(auth("logged-in", 5))
        matches = correlate_auth(list(reversed(events)))
        self.assertEqual(matches[0]["failure_ids"], ["0", "1", "2", "3", "4"])
        self.assertIn("Authentication correlations", report(events))

    def test_separate_sources_and_expiry(self):
        events = [auth("authentication-failure", n) for n in range(5)]
        events += [auth("logged-in", 5, ip="192.0.2.2"), auth("logged-in", 20)]
        self.assertEqual(correlate_auth(events), [])

    def test_duplicate_findings_do_not_inflate_count(self):
        event = {**auth("authentication-failure", 1), "event_id": "same-event"}
        self.assertEqual(correlate_auth([event] * 5 + [auth("logged-in", 5)]), [])

    def test_accounts_do_not_mix_and_success_resets(self):
        events = [auth("authentication-failure", n) for n in range(5)]
        events += [{**auth("logged-in", 5), "username": "other"},
                   auth("logged-in", 6), auth("logged-in", 7)]
        matches = correlate_auth(events)
        self.assertEqual([m["success_id"] for m in matches], ["6"])

    def test_unknown_accounts_are_skipped(self):
        events = [{**auth("authentication-failure", n), "username": ""} for n in range(5)]
        self.assertEqual(correlate_auth(events + [auth("logged-in", 5)]), [])

    def test_username_normalization(self):
        from soclab.core import normalize
        self.assertEqual(normalize({"user": {"name": "labuser"}})["username"], "labuser")
        self.assertEqual(normalize({"data": {"dstuser": "labuser"}})["username"], "labuser")

    def test_missing_or_naive_time(self):
        events = [auth("authentication-failure", n) for n in range(5)]
        events.append({**auth("logged-in", 5), "timestamp": "2026-12-30T00:05:00"})
        self.assertEqual(correlate_auth(events), [])


class IntegrationTests(unittest.TestCase):
    def test_indexer_search(self):
        response = io.BytesIO(json.dumps({"hits": {"hits": [
            {"_id": "a", "_source": {"wazuh": {"rule": {"level": "high", "title": "Test"}}}}
        ]}}).encode())
        opener = Mock()
        opener.open.return_value = response
        env = {"WAZUH_INDEXER_URL": "https://localhost:9200", "WAZUH_INDEXER_USER": "reader",
               "WAZUH_INDEXER_PASSWORD": "example"}
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.build_opener", return_value=opener):
            self.assertEqual(fetch_alerts(9999)[0]["level"], 12)
        req = opener.open.call_args.args[0]
        self.assertEqual(json.loads(req.data)["size"], 1000)
        self.assertIn("wazuh-findings-v5-*", req.full_url)

    def test_ai_rejects_cloud_models(self):
        with patch("urllib.request.build_opener") as opener:
            with self.assertRaises(ValueError):
                explain({}, "example:cloud")
            opener.assert_not_called()

    def test_ai_rejects_remote_metadata(self):
        opener = Mock()
        opener.open.return_value = io.BytesIO(b'{"remote_model":"remote","details":{"format":"gguf"}}')
        with patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaises(ValueError):
                explain({}, "local-alias")
        self.assertEqual(opener.open.call_count, 1)

    def test_ai_minimizes_payload(self):
        opener = Mock()
        opener.open.side_effect = [io.BytesIO(b'{"details":{"format":"gguf"}}'),
                                   io.BytesIO(b'{"response":"Review evidence"}')]
        with patch("urllib.request.build_opener", return_value=opener):
            result = explain({"description": "token=secretvalue", "source_ip": "192.0.2.1"}, "local-model")
        payload = json.loads(opener.open.call_args.args[0].data)
        self.assertNotIn("secretvalue", payload["prompt"])
        self.assertNotIn("192.0.2.1", payload["prompt"])
        self.assertEqual(result, "Review evidence")


if __name__ == "__main__":
    unittest.main()
