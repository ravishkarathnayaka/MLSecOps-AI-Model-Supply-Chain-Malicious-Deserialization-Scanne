"""
Unit tests validating polyglot evasion detection in model files.
"""

import unittest
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.polyglot_rules import detect_polyglot_payload


class TestPolyglotRules(unittest.TestCase):
    def test_clean_png(self):
        png_data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
        findings = detect_polyglot_payload(png_data, "image.png")
        self.assertEqual(len(findings), 0)

    def test_clean_zip(self):
        zip_data = b"PK\x03\x04" + b"\x00" * 64
        findings = detect_polyglot_payload(zip_data, "model.zip")
        self.assertEqual(len(findings), 0)

    def test_png_pickle_polyglot_detected(self):
        # Starts with PNG, has Pickle opcode later
        polyglot = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + b"\x80\x04cos\nsystem\n"
        findings = detect_polyglot_payload(polyglot, "polyglot.png")
        self.assertTrue(any(f.rule_id == "POLYGLOT-DISGUISED-MODEL-ARCHIVE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_jpeg_zip_polyglot_detected(self):
        polyglot = b"\xff\xd8\xff\xe0" + b"\x00" * 20 + b"PK\x03\x04\x14\x00"
        findings = detect_polyglot_payload(polyglot, "avatar.jpg")
        self.assertTrue(any(f.rule_id == "POLYGLOT-DISGUISED-MODEL-ARCHIVE" for f in findings))


if __name__ == "__main__":
    unittest.main()
