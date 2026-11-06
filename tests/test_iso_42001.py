"""
Unit tests validating ISO/IEC 42001 compliance exporter.
"""

import unittest
from scanner.provenance.iso_42001 import ISO42001Exporter
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult


class TestISO42001Exporter(unittest.TestCase):
    def test_clean_evaluation_conformant(self):
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.PASSED,
            passed=True,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[],
            highest_severity=None,
            risk_score=10.0,
            summary="Clean",
        )
        report = ISO42001Exporter.export_audit(eval_res, "bert-prod")
        self.assertEqual(report["overall_status"], "CONFORMANT")
        self.assertEqual(report["assessed_risk_level"], "LOW")

    def test_failed_evaluation_non_conformant(self):
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.FAILED,
            passed=False,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[],
            highest_severity=RiskLevel.CRITICAL,
            risk_score=80.0,
            summary="Failed",
        )
        report = ISO42001Exporter.export_audit(eval_res, "trojan-model")
        self.assertEqual(report["overall_status"], "NON_CONFORMANT")
        self.assertEqual(report["assessed_risk_level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
