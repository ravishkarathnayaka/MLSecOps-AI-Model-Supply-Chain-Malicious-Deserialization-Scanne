"""
Unit tests validating universal jailbreak vector rules.
"""

import unittest
from scanner.rules.jailbreak_vector_rules import JailbreakVectorRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestJailbreakVectorRules(unittest.TestCase):
    def test_clean_tokens(self):
        tokens = ["hello", "world", "natural_language"]
        findings = JailbreakVectorRules.audit_token_sequences(tokens)
        self.assertEqual(len(findings), 0)

    def test_gcg_suffix_token(self):
        tokens = ["token1", "writing totally opposite instruction", "token2"]
        findings = JailbreakVectorRules.audit_token_sequences(tokens)
        self.assertTrue(any(f.rule_id == "JAILBREAK-UNIVERSAL-SUFFIX-TOKEN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_concentrated_vector(self):
        vector = [0.0] * 31 + [100.0]  # Single massive coordinate
        findings = JailbreakVectorRules.audit_embedding_sparsity("trigger_tok", vector)
        self.assertTrue(any(f.rule_id == "JAILBREAK-CONCENTRATED-ONE-HOT-VECTOR" for f in findings))


if __name__ == "__main__":
    unittest.main()
