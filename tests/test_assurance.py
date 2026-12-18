import json
import tempfile
import unittest
from pathlib import Path
from assurance import evaluate, allowed, restore_check
ROOT=Path(__file__).resolve().parents[1]/"examples"
class Tests(unittest.TestCase):
    def test_inventory(self):
        r=evaluate(json.loads((ROOT/"inventory.json").read_text()))
        self.assertTrue(all(x["matches_expected"] for x in r["flows"]))
        self.assertEqual(r["capacity"][0]["ram_percent"],25)
    def test_default_deny(self):
        self.assertFalse(allowed([], "192.0.2.1","198.51.100.1",443))
    def test_first_match(self):
        rules=[{"source":"192.0.2.0/24","destination":"198.51.100.0/24","ports":[443],"action":a} for a in ["deny","allow"]]
        self.assertFalse(allowed(rules,"192.0.2.1","198.51.100.1",443))
    def test_restore(self):
        self.assertEqual(restore_check(json.loads((ROOT/"manifest.json").read_text()),ROOT/"restore")[0]["status"],"verified")
    def test_invalid_restore(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"doc").write_text("changed")
            self.assertEqual(restore_check([{"path":"doc","sha256":"0"*64}],root)[0]["status"],"mismatch")
            self.assertEqual(restore_check([{"path":"../escape","sha256":"0"*64}],root)[0]["status"],"missing-or-invalid")
