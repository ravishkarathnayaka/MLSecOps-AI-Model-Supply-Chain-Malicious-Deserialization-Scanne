"""
Unit tests validating model inversion and embedded PII leakage rules.
"""

import unittest
from scanner.rules.model_inversion_heuristic_rules import ModelInversionHeuristicRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestModelInversionHeuristicRules(unittest.TestCase):
    def test_clean_vocabulary(self):
        tokens = ["apple", "banana", "neural_network", "transformer", "attention"]
        findings = ModelInversionHeuristicRules.audit_tokens_or_strings(tokens)
        self.assertEqual(len(findings), 0)

    def test_aws_key_leak(self):
        tokens = ["hello", "AKIAIOSFODNN7EXAMPLE", "world"]
        findings = ModelInversionHeuristicRules.audit_tokens_or_strings(tokens)
        self.assertTrue(any(f.rule_id == "INVERSION-EMBEDDED-CREDENTIAL-LEAK" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_private_key_leak(self):
        tokens = ["-----BEGIN RSA PRIVATE KEY-----", "regular_token"]
        findings = ModelInversionHeuristicRules.audit_tokens_or_strings(tokens)
        self.assertTrue(any(f.rule_id == "INVERSION-EMBEDDED-CREDENTIAL-LEAK" for f in findings))

    def test_ssn_pattern_leak(self):
        tokens = ["patient_id", "123-45-6789", "diagnosis"]
        findings = ModelInversionHeuristicRules.audit_tokens_or_strings(tokens)
        self.assertTrue(any(f.rule_id == "INVERSION-EMBEDDED-CREDENTIAL-LEAK" for f in findings))


if __name__ == "__main__":
    unittest.main()
