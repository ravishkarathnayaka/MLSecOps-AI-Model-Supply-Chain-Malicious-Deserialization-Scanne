"""
Unit tests validating FP8 E4M3/E5M2 quantization security analyzer.
"""

import unittest
from scanner.analyzers.fp8_e4m3_analyzer import FP8E4M3Analyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestFP8E4M3Analyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = FP8E4M3Analyzer()

    def test_clean_fp8_config(self):
        cfg = {"fmt": "e4m3fn", "weight_block_size": [128, 128]}
        findings = self.analyzer.audit_quantization_config(cfg)
        self.assertEqual(len(findings), 0)

    def test_invalid_block_size(self):
        cfg = {"fmt": "e4m3fn", "weight_block_size": [-128, 128]}
        findings = self.analyzer.audit_quantization_config(cfg)
        self.assertTrue(any(f.rule_id == "FP8-INVALID-BLOCK-SIZE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_nonfinite_scale_factor(self):
        findings = self.analyzer.audit_scale_factors("layer0.weight_scale_inv", [1.0, float("inf")])
        self.assertTrue(any(f.rule_id == "FP8-NONFINITE-SCALE-FACTOR" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
