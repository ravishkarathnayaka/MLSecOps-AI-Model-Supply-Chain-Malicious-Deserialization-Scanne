"""
Unit tests validating White House Executive Order 14110 compliance auditor.
"""

import unittest
from scanner.provenance.wh_executive_order_14110_auditor import ExecutiveOrder14110Auditor
from scanner.rules.policy_engine import EvaluationResult


class TestExecutiveOrder14110Auditor(unittest.TestCase):
    def test_standard_model_evaluation(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = ExecutiveOrder14110Auditor.evaluate_model_obligations(
            total_training_flops=1e24,  # Under 10^26
            evaluation=eval_result,
            model_name="llama-3-8b",
            has_red_team_audit=True,
            has_synthetic_watermarking=True,
        )
        self.assertFalse(report["dual_use_foundation_model"])
        self.assertEqual(report["overall_posture"], "ALIGNED")

    def test_dual_use_threshold_triggered(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = ExecutiveOrder14110Auditor.evaluate_model_obligations(
            total_training_flops=2e26,  # Over 10^26
            evaluation=eval_result,
            model_name="frontier-model",
            has_red_team_audit=True,
            has_synthetic_watermarking=True,
        )
        self.assertTrue(report["dual_use_foundation_model"])
        notif = next(r for r in report["compliance_mandates"] if "Section 4.2(a)" in r["section"])
        self.assertEqual(notif["status"], "NOTIFICATION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
