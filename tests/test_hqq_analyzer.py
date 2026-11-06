"""
Unit tests validating HQQ static quantization security analysis.
"""

import unittest
from scanner.analyzers.hqq_analyzer import HQQAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestHQQAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = HQQAnalyzer(strict_mode=True)

    def test_clean_hqq_meta(self):
        meta = {"nbits": 4, "group_size": 64, "scale": [1.0], "zero": [0.0]}
        findings = self.analyzer.validate_meta(meta, "layer0.meta")
        self.assertEqual(len(findings), 0)

    def test_invalid_nbits_flagged(self):
        meta = {"nbits": 6, "group_size": 64, "scale": [1.0], "zero": [0.0]}
        findings = self.analyzer.validate_meta(meta, "layer0.meta")
        self.assertTrue(any(f.rule_id == "HQQ-INVALID-NBITS" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_invalid_group_size_flagged(self):
        meta = {"nbits": 4, "group_size": 0, "scale": [1.0], "zero": [0.0]}
        findings = self.analyzer.validate_meta(meta, "layer0.meta")
        self.assertTrue(any(f.rule_id == "HQQ-INVALID-GROUP-SIZE" for f in findings))

    def test_missing_scale_flagged(self):
        meta = {"nbits": 4, "group_size": 64, "zero": [0.0]}
        findings = self.analyzer.validate_meta(meta, "layer0.meta")
        self.assertTrue(any(f.rule_id == "HQQ-MISSING-SCALE-METADATA" for f in findings))


if __name__ == "__main__":
    unittest.main()
