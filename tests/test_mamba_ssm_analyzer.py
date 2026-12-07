"""
Unit tests validating Mamba / Mamba-2 State Space Model (SSM) analyzer.
"""

import unittest
from scanner.analyzers.mamba_ssm_analyzer import MambaSSMAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestMambaSSMAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = MambaSSMAnalyzer()

    def test_clean_ssm_config(self):
        config = {"state_size": 16, "conv_kernel": 4, "expand": 2}
        findings = self.analyzer.audit_ssm_config(config)
        self.assertEqual(len(findings), 0)

    def test_anomalous_state_dim(self):
        config = {"state_size": 4096, "conv_kernel": 4}
        findings = self.analyzer.audit_ssm_config(config)
        self.assertTrue(any(f.rule_id == "SSM-ANOMALOUS-STATE-DIM" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_nonfinite_a_log(self):
        findings = self.analyzer.audit_a_log_stability("backbone.layers.0.mixer.A_log", [0.5, float("nan"), 1.2])
        self.assertTrue(any(f.rule_id == "SSM-NONFINITE-TRANSITION-MATRIX" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_state_explosion_a_log(self):
        findings = self.analyzer.audit_a_log_stability("backbone.layers.1.mixer.A_log", [0.1, 25.0])
        self.assertTrue(any(f.rule_id == "SSM-STATE-EXPLOSION-RISK" for f in findings))


if __name__ == "__main__":
    unittest.main()
