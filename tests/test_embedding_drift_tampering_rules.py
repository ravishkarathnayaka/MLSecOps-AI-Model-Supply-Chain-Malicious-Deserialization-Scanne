"""
Unit tests validating embedding drift tampering rules.
"""

import unittest
from scanner.rules.embedding_drift_tampering_rules import EmbeddingDriftTamperingRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestEmbeddingDriftTamperingRules(unittest.TestCase):
    def test_zero_drift_identical_vectors(self):
        v = [0.1, 0.2, 0.3, 0.4]
        findings = EmbeddingDriftTamperingRules.audit_concept_vector_drift("safety_anchor", v, v)
        self.assertEqual(len(findings), 0)

    def test_excessive_drift(self):
        v_base = [1.0, 0.0, 0.0]
        v_drifted = [-1.0, 0.0, 0.0]  # Opposite direction, distance = 2.0 > 0.35
        findings = EmbeddingDriftTamperingRules.audit_concept_vector_drift("ethical_alignment", v_base, v_drifted)
        self.assertTrue(any(f.rule_id == "EMBEDDING-UNEXPECTED-SEMANTIC-DRIFT" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)


if __name__ == "__main__":
    unittest.main()
