"""
Unit tests validating HIPAA clinical AI compliance auditor.
"""

import unittest
from scanner.provenance.hipaa_healthcare_ai_auditor import HIPAAHealthcareAIAuditor
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestHIPAAHealthcareAIAuditor(unittest.TestCase):
    def test_hipaa_ready_model(self):
        eval_res = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = HIPAAHealthcareAIAuditor.audit_clinical_model(eval_res, "radiology-v3")
        self.assertEqual(report["clinical_deployment_status"], "HIPAA_READY")

    def test_exfil_beacon_fails_hipaa(self):
        finding = Finding(
            rule_id="CANARY-EXFIL",
            title="OAST Beacon",
            severity=RiskLevel.HIGH,
            description="Exfil beacon.",
            location="config.json",
            category="data_exfiltration",
        )
        eval_res = EvaluationResult(passed=False, score=60.0, findings=[finding], violations=[])
        report = HIPAAHealthcareAIAuditor.audit_clinical_model(eval_res, "leaky-clinical-llm")
        self.assertEqual(report["clinical_deployment_status"], "HIPAA_NON_COMPLIANT")


if __name__ == "__main__":
    unittest.main()
