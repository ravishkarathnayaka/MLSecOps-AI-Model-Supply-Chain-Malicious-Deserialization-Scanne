"""
Unit tests validating CISA Secure AI System Development guidelines exporter.
"""

import unittest
from scanner.core.reporter import Finding
from scanner.provenance.cisa_guidelines import CISAGuidelinesExporter
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult


class TestCISAGuidelinesExporter(unittest.TestCase):
    def test_clean_model_aligned(self):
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
        report = CISAGuidelinesExporter.generate_checklist(eval_res, "clean.safetensors")
        self.assertEqual(report["overall_status"], "ALIGNED")

    def test_pickle_model_unaligned(self):
        f = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-PICKLE",
            title="Pickle Deserialization",
            severity=RiskLevel.CRITICAL,
            description="Pickle payload",
            location="weights.pkl",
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
        report = CISAGuidelinesExporter.generate_checklist(eval_res, "weights.pkl")
        self.assertEqual(report["overall_status"], "UNALIGNED")
        dev_pillar = next(p for p in report["pillars"] if "2. Secure Development" in p["pillar"])
        self.assertFalse(dev_pillar["compliant"])


if __name__ == "__main__":
    unittest.main()
