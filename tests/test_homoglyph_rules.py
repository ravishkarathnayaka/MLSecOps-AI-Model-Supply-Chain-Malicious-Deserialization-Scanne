"""
Unit tests validating Unicode homoglyph and invisible character detection.
"""

import unittest
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.homoglyph_rules import scan_for_homoglyphs


class TestHomoglyphRules(unittest.TestCase):
    def test_clean_ascii_key(self):
        findings = scan_for_homoglyphs("model.encoder.layers.0.weight")
        self.assertEqual(len(findings), 0)

    def test_zero_width_space_flagged(self):
        # Insert zero-width space \u200b
        spoofed = "model.encoder\u200b.weight"
        findings = scan_for_homoglyphs(spoofed, "layer_name")
        self.assertTrue(any(f.rule_id == "UNICODE-INVISIBLE-OR-BIDI-CHAR" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_bidi_override_flagged(self):
        # Insert right-to-left override \u202e
        spoofed = "model.\u202ege.weight"
        findings = scan_for_homoglyphs(spoofed)
        self.assertTrue(any(f.rule_id == "UNICODE-INVISIBLE-OR-BIDI-CHAR" for f in findings))

    def test_mixed_script_cyrillic_spoof_flagged(self):
        # 'а' is Cyrillic small letter a (\u0430) mixed with Latin 'model.weight'
        spoofed = "model.wеight"  # Cyrillic 'е' (\u0435)
        findings = scan_for_homoglyphs(spoofed)
        self.assertTrue(any(f.rule_id == "UNICODE-MIXED-SCRIPT-HOMOGLYPH" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)


if __name__ == "__main__":
    unittest.main()
