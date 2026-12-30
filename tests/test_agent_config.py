import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("agent_config", Path(__file__).resolve().parents[1] / "scripts/plan-parrot-config.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class AgentConfigTests(unittest.TestCase):
    def test_adds_monitoring(self):
        result = module.configure("<ossec_config><syscheck><disabled>no</disabled></syscheck></ossec_config>")
        self.assertIn(module.FIM, result)
        self.assertIn("<location>journald</location>", result)
        self.assertIn("<disabled>yes</disabled>", result)

    def test_existing_journal(self):
        result = module.configure("<ossec_config><localfile><log_format>journald</log_format><location>journald</location></localfile></ossec_config>")
        self.assertEqual(result.count("<location>journald</location>"), 1)

    def test_disables_existing_response(self):
        result = module.configure("<ossec_config><active-response><disabled>no</disabled><repeated_offenders>5</repeated_offenders></active-response></ossec_config>")
        self.assertIn("<disabled>yes</disabled>", result)
        self.assertIn("<repeated_offenders>5</repeated_offenders>", result)

    def test_disables_response_without_disabled_option(self):
        result = module.configure("<ossec_config><active-response></active-response></ossec_config>")
        self.assertIn("<active-response>\n  <disabled>yes</disabled>", result)

    def test_refuses_duplicate_response(self):
        with self.assertRaises(ValueError):
            module.configure("<ossec_config><active-response/><active-response/></ossec_config>")

    def test_refuses_duplicate_syscheck(self):
        with self.assertRaises(ValueError):
            module.configure("<ossec_config><syscheck/><syscheck/></ossec_config>")
