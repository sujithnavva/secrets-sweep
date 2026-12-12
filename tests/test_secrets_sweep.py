import unittest
from secrets_sweep import scan_text
class TestScan(unittest.TestCase):
    def test_detects_and_redacts(self):
        f = scan_text("key = '" + "AKIA" + "IOSFODNN7EXAMPLE'")
        self.assertTrue(f); self.assertEqual(f[0]["value"], "[REDACTED]")
    def test_clean(self):
        self.assertEqual(scan_text("hello world"), [])
if __name__ == "__main__":
    unittest.main()
