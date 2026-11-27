"""
Unit tests validating Singapore AI Verify exporter.
"""

import unittest
from scanner.provenance.singapore_ai_verify_exporter import SingaporeAIVerifyExporter
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestSingaporeAIVerifyExporter(unittest.TestCase):
    def test_clean_model(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = SingaporeAIVerifyExporter.generate_ai_verify_assessment(eval_result, "clean-model")
        self.assertEqual(report["overall_status"], "PASS")
        self.assertEqual(len(report["evaluated_principles"]), 6)

    def test_security_violation(self):
        finding = Finding(
            rule_id="PICKLE-RCE",
            title="Pickle RCE",
            severity=RiskLevel.CRITICAL,
            description="Remote execution.",
            location="model.pkl",
            category="deserialization",
        )
        eval_result = EvaluationResult(passed=False, score=0.0, findings=[finding], violations=[])
        report = SingaporeAIVerifyExporter.generate_ai_verify_assessment(eval_result, "bad-model")
        self.assertEqual(report["overall_status"], "ACTION_REQUIRED")
        p03 = next(p for p in report["evaluated_principles"] if p["principle_code"] == "P03")
        self.assertEqual(p03["conformance_status"], "NON_CONFORMANT")


if __name__ == "__main__":
    unittest.main()
