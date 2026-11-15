"""
Unit tests validating adversarial activation and backdoor trigger rules.
"""

import unittest
from scanner.rules.adversarial_activation_rules import AdversarialActivationRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestAdversarialActivationRules(unittest.TestCase):
    def test_clean_tokens(self):
        tokens = ["cat", "dog", "house", "car"]
        findings = AdversarialActivationRules.audit_trigger_tokens(tokens)
        self.assertEqual(len(findings), 0)

    def test_backdoor_trigger_marker(self):
        tokens = ["normal_word", "badnet_marker_v1", "another_word"]
        findings = AdversarialActivationRules.audit_trigger_tokens(tokens)
        self.assertTrue(any(f.rule_id == "BACKDOOR-KNOWN-TRIGGER-MARKER" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_normal_embedding_norm(self):
        vector = [0.1] * 768
        findings = AdversarialActivationRules.audit_embedding_vector_norms(42, vector)
        self.assertEqual(len(findings), 0)

    def test_outlier_embedding_norm(self):
        vector = [10.0] * 768  # norm = sqrt(768 * 100) = sqrt(76800) ~ 277 > 150
        findings = AdversarialActivationRules.audit_embedding_vector_norms(999, vector)
        self.assertTrue(any(f.rule_id == "BACKDOOR-ANOMALOUS-EMBEDDING-NORM" for f in findings))


if __name__ == "__main__":
    unittest.main()
