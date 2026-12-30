import importlib.util
import tempfile
import unittest
from pathlib import Path

from soclab.store import save_findings

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(importlib.util.find_spec("streamlit"), "Streamlit is not installed")
class DashboardTests(unittest.TestCase):
    def test_fixture_and_filter(self):
        from streamlit.testing.v1 import AppTest
        app = AppTest.from_file(str(ROOT / "dashboard.py")).run(timeout=30)
        self.assertFalse(app.exception)
        self.assertEqual(app.metric[0].value, "3")
        app.slider[0].set_value(12).run(timeout=30)
        self.assertFalse(app.exception)
        self.assertEqual(len(app.dataframe[0].value), 1)

    def test_local_store(self):
        from streamlit.testing.v1 import AppTest
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.db"
            save_findings(path, [{"id": "a", "timestamp": "2026-01-01T00:00:00Z",
                                  "agent": "lab", "level": 12, "description": "Review",
                                  "source_ip": "", "action": ""}])
            app = AppTest.from_file(str(ROOT / "dashboard.py")).run(timeout=30)
            app.sidebar.selectbox[0].set_value("Local finding store").run(timeout=30)
            app.sidebar.text_input[0].set_value(str(path)).run(timeout=30)
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[0].value, "1")
