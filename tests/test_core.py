import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import importlib.util
_spec=importlib.util.spec_from_file_location('core', Path(__file__).resolve().parents[1]/'src'/'owasp_top10_finding_classifier'/'core.py')
core=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(core)
sys.modules['core']=core
from core import analyze, classify
import unittest
class T(unittest.TestCase):
    def test_sqli(self): self.assertIn("A03",classify({"title":"SQL injection in login"})["category"])
    def test_idor(self): self.assertIn("A01",classify({"title":"IDOR on invoices"})["category"])
    def test_misconfig(self): self.assertIn("A05",classify({"title":"Directory listing enabled"})["category"])
    def test_auth(self): self.assertIn("A07",classify({"title":"Weak password, no MFA"})["category"])
    def test_ssrf(self): self.assertIn("A10",classify({"title":"SSRF via webhook URL"})["category"])
    def test_crypto(self): self.assertIn("A02",classify({"title":"Passwords hashed with MD5"})["category"])
    def test_unclassified(self): self.assertIn("Unclassified",classify({"title":"Something odd"})["category"])
    def test_distribution(self):
        r=analyze([{"title":"XSS in comment"},{"title":"Stored XSS in profile"}]); self.assertEqual(sum(r["distribution"].values()),2); self.assertEqual(r["classified"],2)
    def test_matched_keywords(self): self.assertTrue(classify({"title":"SQL injection"})["matched"])
    def test_empty(self): self.assertEqual(analyze([])["total"],0)

if __name__=='__main__': unittest.main()
