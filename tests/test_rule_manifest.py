import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validate_detections", ROOT / "scripts/validate-detections.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.rules = json.loads((ROOT / "detections/ssh-rules.json").read_text())

    def test_valid_manifest(self):
        self.assertEqual(module.validate(self.rules), 2)

    def test_duplicate_id_rejected(self):
        self.rules[1]["sigma_id"] = self.rules[0]["sigma_id"]
        with self.assertRaises(ValueError):
            module.validate(self.rules)

    def test_wrong_integration_rejected(self):
        self.rules[0]["detection"]["selection"]["wazuh.integration.name"] = "other"
        with self.assertRaises(ValueError):
            module.validate(self.rules)

    def test_empty_manifest_rejected(self):
        with self.assertRaises(ValueError):
            module.validate([])
