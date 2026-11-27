"""
Unit tests validating DPO and RLHF preference tampering rules.
"""

import unittest
from scanner.rules.dpo_rlhf_preference_tampering_rules import DPORLHFTamperingRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestDPORLHFTamperingRules(unittest.TestCase):
    def test_clean_dpo_config(self):
        config = {"beta": 0.1, "loss_type": "sigmoid", "label_smoothing": 0.0}
        findings = DPORLHFTamperingRules.audit_dpo_training_config(config)
        self.assertEqual(len(findings), 0)

    def test_anomalous_beta(self):
        config = {"beta": 10.0}
        findings = DPORLHFTamperingRules.audit_dpo_training_config(config)
        self.assertTrue(any(f.rule_id == "DPO-ANOMALOUS-BETA-HYPERPARAMETER" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_preference_inversion(self):
        # 8 out of 10 rejected scores are higher than chosen
        chosen = [1.0] * 10
        rejected = [2.0] * 8 + [0.5] * 2
        findings = DPORLHFTamperingRules.audit_preference_margins(chosen, rejected)
        self.assertTrue(any(f.rule_id == "DPO-PREFERENCE-INVERSION-DETECTED" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
