"""
Unit tests validating EU AI Act conformity assessment generator.
"""

import unittest
from scanner.core.reporter import Finding
from scanner.provenance.eu_ai_act import EUAIActGenerator
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult


class TestEUAIActGenerator(unittest.TestCase):
    def test_clean_model_conformant(self):
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.PASSED,
            passed=True,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[],
            highest_severity=None,
            risk_score=0.0,
            summary="Clean",
        )
        report = EUAIActGenerator.generate_assessment(eval_res, "safe_model.safetensors")
        self.assertEqual(report["overall_conformity"], "CONFORMANT")

    def test_vulnerable_model_non_conformant(self):
        f = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-REDUCE",
            title="Pickle Code Execution",
            severity=RiskLevel.CRITICAL,
            description="Opcode injection",
            location="trojan.pkl",
            category="deserialization_injection",
        )
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.FAILED,
            passed=False,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[f],
            highest_severity=RiskLevel.CRITICAL,
            risk_score=85.0,
            summary="Failed",
        )
        report = EUAIActGenerator.generate_assessment(eval_res, "trojan.pkl")
        self.assertEqual(report["overall_conformity"], "NON_CONFORMANT")
        art15 = next(item for item in report["checklist"] if item["article"] == "Article 15")
        self.assertFalse(art15["compliant"])


if __name__ == "__main__":
    unittest.main()
