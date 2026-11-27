"""
Unit tests validating ControlNet weight security analyzer.
"""

import unittest
from scanner.analyzers.controlnet_weight_analyzer import ControlNetWeightAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestControlNetWeightAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = ControlNetWeightAnalyzer()

    def test_benign_zero_conv(self):
        weights = [0.0] * 100
        findings = self.analyzer.audit_zero_conv_weights("controlnet_zero_convs.0.weight", weights)
        self.assertEqual(len(findings), 0)

    def test_tampered_zero_conv(self):
        weights = [10.0] * 100  # mean_abs = 10.0 > 5.0
        findings = self.analyzer.audit_zero_conv_weights("controlnet_zero_convs.0.weight", weights)
        self.assertTrue(any(f.rule_id == "CONTROLNET-PREACTIVATED-ZERO-CONV-TAMPERING" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_unusual_hint_channels(self):
        findings = self.analyzer.audit_conditioning_channels(128)
        self.assertTrue(any(f.rule_id == "CONTROLNET-UNUSUAL-HINT-CHANNELS" for f in findings))


if __name__ == "__main__":
    unittest.main()
