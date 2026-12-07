"""
Unit tests validating Canada AIDA high-impact AI compliance auditor.
"""

import unittest
from scanner.provenance.canada_aida_auditor import CanadaAIDAAuditor
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestCanadaAIDAAuditor(unittest.TestCase):
    def test_compliant_high_impact_system(self):
        eval_res = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = CanadaAIDAAuditor.generate_aida_assessment(eval_res, "credit-scoring-v2")
        self.assertEqual(report["overall_status"], "COMPLIANT")

    def test_missing_disclosure_fails(self):
        eval_res = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = CanadaAIDAAuditor.generate_aida_assessment(
            eval_res,
            model_name="opaque-model",
            has_plain_language_disclosure=False,
        )
        self.assertEqual(report["overall_status"], "NON_COMPLIANT")


if __name__ == "__main__":
    unittest.main()
