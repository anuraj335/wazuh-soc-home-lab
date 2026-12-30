import unittest
from unittest.mock import patch

from soclab.fim_check import check


class FimCheckTests(unittest.TestCase):
    def test_exact_path_query(self):
        path = "/var/lib/wazuh-lab/fim/verification-123.txt"
        with patch("soclab.fim_check._search", return_value=[{"id": "finding"}]) as search:
            self.assertEqual(check(path)[0]["id"], "finding")
            search.assert_called_once_with(100, index="wazuh-findings-v5-*",
                                           query={"term": {"file.path": path}})

    def test_rejects_other_paths(self):
        with self.assertRaises(ValueError):
            check("/etc/passwd")
