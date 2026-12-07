"""
Unit tests validating SR 11-7 / FINRA financial AI model risk management auditor.
"""

import unittest
from scanner.provenance.finra_sec_ai_model_risk_auditor import FINRASR117ModelRiskAuditor
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestFINRASR117ModelRiskAuditor(unittest.TestCase):
    def test_approved_financial_model(self):
        eval_res = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = FINRASR117ModelRiskAuditor.generate_mrm_report(eval_res, "credit-risk-v4")
        self.assertEqual(report["mrm_approval_rating"], "APPROVED_MRM")

    def test_supply_chain_issue_holds_model(self):
        finding = Finding(
            rule_id="PICKLE-RCE",
            title="Unsafe Pickle",
            severity=RiskLevel.CRITICAL,
            description="Arbitrary code exec.",
            location="model.pkl",
            category="deserialization",
        )
        eval_res = EvaluationResult(passed=False, score=10.0, findings=[finding], violations=[])
        report = FINRASR117ModelRiskAuditor.generate_mrm_report(eval_res, "untrusted-quant")
        self.assertEqual(report["mrm_approval_rating"], "HOLD_MRM_REVIEW")


if __name__ == "__main__":
    unittest.main()
