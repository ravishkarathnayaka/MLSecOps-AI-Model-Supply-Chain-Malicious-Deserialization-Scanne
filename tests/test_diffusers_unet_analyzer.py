"""
Unit tests validating Diffusers UNet and scheduler security analyzer.
"""

import unittest
from scanner.analyzers.diffusers_unet_analyzer import DiffusersUNetAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestDiffusersUNetAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = DiffusersUNetAnalyzer()

    def test_clean_unet_config(self):
        config = {
            "sample_size": 64,
            "in_channels": 4,
            "out_channels": 4,
        }
        findings = self.analyzer.audit_unet_config(config)
        self.assertEqual(len(findings), 0)

    def test_anomalous_sample_size(self):
        config = {"sample_size": 16384}
        findings = self.analyzer.audit_unet_config(config)
        self.assertTrue(any(f.rule_id == "DIFFUSION-ANOMALOUS-SAMPLE-SIZE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_invalid_scheduler_betas(self):
        config = {
            "num_train_timesteps": 1000,
            "beta_start": 0.5,
            "beta_end": 0.2,  # beta_start >= beta_end
        }
        findings = self.analyzer.audit_scheduler_config(config)
        self.assertTrue(any(f.rule_id == "DIFFUSION-INVALID-BETA-SCHEDULE" for f in findings))


if __name__ == "__main__":
    unittest.main()
