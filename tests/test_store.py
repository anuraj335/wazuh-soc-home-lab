import os
import tempfile
import unittest
from pathlib import Path

from soclab.store import load_findings, save_findings


class StoreTests(unittest.TestCase):
    def test_private_deduplicated_store(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.db"
            a = {"id": "1", "index": "a", "timestamp": "2026-01-01"}
            b = {"id": "1", "index": "b", "timestamp": "2026-01-02"}
            self.assertEqual(save_findings(path, [a, a, b]), 2)
            self.assertEqual(save_findings(path, [a, b]), 0)
            self.assertEqual(load_findings(path, 1), [b])
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_rejects_public_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store"
            path.touch()
            os.chmod(path, 0o644)
            with self.assertRaises(PermissionError):
                save_findings(path, [])
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                load_findings(link)

    def test_transaction_rolls_back(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store"
            save_findings(path, [])
            with self.assertRaises(ValueError):
                save_findings(path, [{"id": "ok"}, {}])
            self.assertEqual(load_findings(path), [])
