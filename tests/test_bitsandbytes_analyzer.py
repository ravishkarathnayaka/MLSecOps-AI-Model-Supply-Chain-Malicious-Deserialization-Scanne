"""
Unit tests validating bitsandbytes static quantization security checks.
"""

import unittest
from scanner.analyzers.bitsandbytes_analyzer import BitsAndBytesAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestBitsAndBytesAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = BitsAndBytesAnalyzer(strict_mode=True)

    def test_valid_quant_type_nf4(self):
        findings = self.analyzer.validate_quant_type("nf4")
        self.assertEqual(len(findings), 0)

    def test_invalid_quant_type_flagged(self):
        findings = self.analyzer.validate_quant_type("custom_malicious_type")
        self.assertTrue(any(f.rule_id == "BNB-INVALID-QUANT-TYPE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_clean_quant_map(self):
        # 16 standard NF4 float values
        qmap = [-1.0, -0.69, -0.5, -0.3, -0.15, -0.05, 0.0, 0.05, 0.15, 0.3, 0.5, 0.69, 0.8, 0.9, 0.95, 1.0]
        findings = self.analyzer.validate_quant_map(qmap, expected_size=16)
        self.assertEqual(len(findings), 0)

    def test_nan_in_quant_map_flagged(self):
        qmap = [float("nan")] * 16
        findings = self.analyzer.validate_quant_map(qmap, expected_size=16)
        self.assertTrue(any(f.rule_id == "BNB-CORRUPTED-QUANT-CODEBOOK" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_negative_absmax_flagged(self):
        findings = self.analyzer.validate_absmax_factors([-0.5, 1.2, 0.8])
        self.assertTrue(any(f.rule_id == "BNB-NEGATIVE-ABSMAX-FACTOR" for f in findings))


if __name__ == "__main__":
    unittest.main()
