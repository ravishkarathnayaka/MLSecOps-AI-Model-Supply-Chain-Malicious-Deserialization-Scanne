"""
Unit tests validating COPPA & FERPA educational AI privacy auditor.
"""

import unittest
from scanner.provenance.coppa_ferpa_ai_privacy_auditor import COPPAFERPAPrivacyAuditor
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestCOPPAFERPAPrivacyAuditor(unittest.TestCase):
    def test_clean_educational_model(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = COPPAFERPAPrivacyAuditor.evaluate_educational_privacy(
            evaluation=eval_result,
            model_name="edtech-tutor",
            includes_parental_consent_gate=True,
        )
        self.assertEqual(report["overall_educational_readiness"], "APPROVED_FOR_STUDENTS")

    def test_pii_violation(self):
        finding = Finding(
            rule_id="PII-STUDENT-RECORD",
            title="Student Record Memorized",
            severity=RiskLevel.HIGH,
            description="Student ID leak.",
            location="weights.bin",
            category="privacy_leakage",
        )
        eval_result = EvaluationResult(passed=False, score=0.0, findings=[finding], violations=[])
        report = COPPAFERPAPrivacyAuditor.evaluate_educational_privacy(
            evaluation=eval_result,
            model_name="bad-tutor",
            includes_parental_consent_gate=True,
        )
        self.assertEqual(report["overall_educational_readiness"], "UNAPPROVED_PRIVACY_RISK")


if __name__ == "__main__":
    unittest.main()
