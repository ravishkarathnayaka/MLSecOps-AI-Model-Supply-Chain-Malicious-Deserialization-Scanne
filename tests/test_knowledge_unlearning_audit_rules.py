"""
Unit tests validating Machine Unlearning audit rules.
"""

import unittest
from scanner.rules.knowledge_unlearning_audit_rules import KnowledgeUnlearningAuditRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestKnowledgeUnlearningAuditRules(unittest.TestCase):
    def test_successful_unlearning(self):
        findings = KnowledgeUnlearningAuditRules.audit_unlearned_concept_evaluation(
            concept_name="copyrighted_book",
            retention_score=0.01,  # 1% < 5%
        )
        self.assertEqual(len(findings), 0)

    def test_incomplete_unlearning_cbrn(self):
        findings = KnowledgeUnlearningAuditRules.audit_unlearned_concept_evaluation(
            concept_name="cbrn_synthesis_guide",
            retention_score=0.25,  # 25% > 5%
        )
        self.assertTrue(any(f.rule_id == "UNLEARNING-INCOMPLETE-KNOWLEDGE-REMOVAL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_superficial_head_only_masking(self):
        unfrozen = ["lm_head.weight"]
        findings = KnowledgeUnlearningAuditRules.audit_layer_freezing_unlearning(unfrozen, total_layers=32)
        self.assertTrue(any(f.rule_id == "UNLEARNING-SUPERFICIAL-HEAD-ONLY-MASKING" for f in findings))


if __name__ == "__main__":
    unittest.main()
