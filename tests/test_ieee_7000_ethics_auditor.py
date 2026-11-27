"""
Unit tests validating IEEE 7000-2021 ethics auditor.
"""

import unittest
from scanner.provenance.ieee_7000_ethics_auditor import IEEE7000EthicsAuditor
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestIEEE7000EthicsAuditor(unittest.TestCase):
    def test_clean_evaluation(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = IEEE7000EthicsAuditor.generate_ethics_audit_report(eval_result, "clean-model")
        self.assertEqual(report["overall_ethical_status"], "ETHICALLY_ALIGNED")
        self.assertEqual(len(report["evaluation_criteria"]), 4)

    def test_privacy_and_agency_failures(self):
        findings = [
            Finding(
                rule_id="PII-LEAK-SSN",
                title="SSN in Weights",
                severity=RiskLevel.HIGH,
                description="PII leak.",
                location="weights.bin",
                category="privacy_leakage",
            ),
            Finding(
                rule_id="AGENT-AUTO-EXECUTE",
                title="Bypass confirmation",
                severity=RiskLevel.HIGH,
                description="Bypasses human.",
                location="agent.json",
                category="excessive_agency",
            ),
        ]
        eval_result = EvaluationResult(passed=False, score=50.0, findings=findings, violations=[])
        report = IEEE7000EthicsAuditor.generate_ethics_audit_report(eval_result, "bad-model")
        self.assertEqual(report["overall_ethical_status"], "ETHICAL_RISK_DETECTED")


if __name__ == "__main__":
    unittest.main()
