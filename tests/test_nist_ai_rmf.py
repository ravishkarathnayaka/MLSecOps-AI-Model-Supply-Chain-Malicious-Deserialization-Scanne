"""
Unit tests validating NIST AI RMF compliance report generation.
"""

import unittest
from scanner.core.reporter import Finding
from scanner.provenance.nist_ai_rmf import NISTRMFGenerator
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult


class TestNISTRMFGenerator(unittest.TestCase):
    def test_clean_model_report(self):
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
        report = NISTRMFGenerator.generate_report(eval_res, "resnet50")
        self.assertEqual(report["status"], "COMPLIANT")
        self.assertEqual(report["model_identifier"], "resnet50")

    def test_mapped_findings_report(self):
        f = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-REDUCE",
            title="Pickle Code Execution",
            severity=RiskLevel.CRITICAL,
            description="Opcode injection",
            location="model.pkl",
            category="deserialization_injection",
        )
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.FAILED,
            passed=False,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[f],
            highest_severity=RiskLevel.CRITICAL,
            risk_score=90.0,
            summary="Failed",
        )
        report = NISTRMFGenerator.generate_report(eval_res, "trojan.pkl")
        self.assertEqual(report["status"], "NON_COMPLIANT")
        self.assertIn("MANAGE", report["evaluated_functions"])
        self.assertEqual(report["control_evaluations"][0]["subcat"], "MANAGE-1.3")


if __name__ == "__main__":
    unittest.main()
