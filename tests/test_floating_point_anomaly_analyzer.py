"""
Unit tests validating floating point anomaly and mantissa steganography analyzer.
"""

import math
import os
import unittest
from scanner.analyzers.floating_point_anomaly_analyzer import FloatingPointAnomalyAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestFloatingPointAnomalyAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = FloatingPointAnomalyAnalyzer()

    def test_clean_floats(self):
        clean_values = [0.1 * i for i in range(100)]
        findings = self.analyzer.analyze_values("layer1.weight", clean_values)
        self.assertEqual(len(findings), 0)

    def test_nan_poisoning(self):
        poisoned_values = [0.5] * 90 + [float("nan")] * 10
        findings = self.analyzer.analyze_values("layer1.weight", poisoned_values)
        self.assertTrue(any(f.rule_id == "FP-NAN-POISONING-DETECTED" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_inf_poisoning(self):
        inf_values = [0.2] * 95 + [float("inf")] * 5
        findings = self.analyzer.analyze_values("layer2.bias", inf_values)
        self.assertTrue(any(f.rule_id == "FP-INF-POISONING-DETECTED" for f in findings))

    def test_subnormal_trap(self):
        # 1e-40 is subnormal for IEEE 754 float32
        subnormal_values = [0.01] * 80 + [1e-40] * 20
        findings = self.analyzer.analyze_values("dos_layer.weight", subnormal_values)
        self.assertTrue(any(f.rule_id == "FP-SUBNORMAL-DOS-TRAP" for f in findings))

    def test_mantissa_entropy_steganography(self):
        # High entropy random payload in LSB
        random_bytes = bytearray(os.urandom(1024))
        findings = self.analyzer.analyze_mantissa_entropy("stego_layer", bytes(random_bytes))
        self.assertTrue(any(f.rule_id == "FP-MANTISSA-STEGANOGRAPHY-PAYLOAD" for f in findings))


if __name__ == "__main__":
    unittest.main()
