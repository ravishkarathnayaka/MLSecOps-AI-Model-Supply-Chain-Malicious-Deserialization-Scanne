"""
Unit tests validating ISO/IEC 23894 AI risk management exporter.
"""

import unittest
from scanner.provenance.iso_iec_23894_risk_manager import ISO23894RiskManager
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestISO23894RiskManager(unittest.TestCase):
    def test_clean_evaluation(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        profile = ISO23894RiskManager.generate_risk_treatment_profile(eval_result, "clean-model")
        self.assertEqual(profile["overall_conformity"], "COMPLIANT")
        self.assertEqual(profile["residual_risk_level"], "LOW")
        self.assertEqual(len(profile["risk_clauses"]), 4)

    def test_critical_risk_profile(self):
        finding = Finding(
            rule_id="PICKLE-EXEC-CRITICAL",
            title="Critical Code Exec",
            severity=RiskLevel.CRITICAL,
            description="Remote shell.",
            location="model.pkl",
            category="deserialization",
        )
        eval_result = EvaluationResult(passed=False, score=0.0, findings=[finding], violations=[])
        profile = ISO23894RiskManager.generate_risk_treatment_profile(eval_result, "bad-model")
        self.assertEqual(profile["overall_conformity"], "NON_COMPLIANT")
        self.assertEqual(profile["residual_risk_level"], "VERY_HIGH")


if __name__ == "__main__":
    unittest.main()
