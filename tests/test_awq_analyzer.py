"""
Unit tests validating AWQ (Activation-aware Weight Quantization) static security analysis.
"""

import unittest
from scanner.analyzers.awq_analyzer import AWQAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestAWQAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = AWQAnalyzer(strict_mode=True)

    def test_clean_awq_metadata(self):
        names = ["model.layers.0.qweight", "model.layers.0.qzeros", "model.layers.0.scales"]
        shapes = {
            "model.layers.0.qweight": [4096, 512],
            "model.layers.0.scales": [4096, 512],
        }
        findings = self.analyzer.analyze_tensor_metadata(names, shapes)
        self.assertEqual(len(findings), 0)

    def test_missing_scales_tensor(self):
        names = ["model.layers.0.qweight", "model.layers.0.qzeros"]
        findings = self.analyzer.analyze_tensor_metadata(names, {})
        self.assertTrue(any(f.rule_id == "AWQ-MISSING-SCALES-TENSOR" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_missing_qzeros_strict_mode(self):
        names = ["model.layers.0.qweight", "model.layers.0.scales"]
        findings = self.analyzer.analyze_tensor_metadata(names, {})
        self.assertTrue(any(f.rule_id == "AWQ-MISSING-QZEROS-TENSOR" for f in findings))

    def test_dimension_mismatch_flagged(self):
        names = ["model.layers.0.qweight", "model.layers.0.scales"]
        shapes = {
            "model.layers.0.qweight": [4096, 512],
            "model.layers.0.scales": [4096, 128],  # Invalid ratio
        }
        findings = self.analyzer.analyze_tensor_metadata(names, shapes)
        self.assertTrue(any(f.rule_id == "AWQ-PACKED-DIMENSION-MISMATCH" for f in findings))

    def test_disguised_native_binary_detected(self):
        findings = self.analyzer.analyze_bytes(b"\x7fELF\x02\x01\x01\x00", "trojan.awq")
        self.assertTrue(any(f.rule_id == "AWQ-DISGUISED-NATIVE-EXECUTABLE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
