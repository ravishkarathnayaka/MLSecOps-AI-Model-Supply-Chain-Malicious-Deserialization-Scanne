"""
Unit tests validating Slack and Microsoft Teams webhook alert formatting.
"""

import unittest
from admission_gate.webhook_notifier import WebhookNotifier
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult, PolicyViolation


class TestWebhookNotifier(unittest.TestCase):
    def test_format_slack_rejected(self):
        f = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-REDUCE",
            title="Pickle Code Execution",
            severity=RiskLevel.CRITICAL,
            description="Malicious opcode payload",
            location="trojan.pkl",
        )
        viol = PolicyViolation(finding=f, threshold=RiskLevel.HIGH, message="Violation")
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.FAILED,
            passed=False,
            fail_threshold=RiskLevel.HIGH,
            violations=[viol],
            findings=[f],
            highest_severity=RiskLevel.CRITICAL,
            risk_score=95.0,
            summary="Rejected",
        )
        payload = WebhookNotifier.format_slack_payload(eval_res, "models/trojan.pkl")
        self.assertIn("blocks", payload)
        self.assertEqual(payload["color"], "#FF0000")
        self.assertIn("CRITICAL SECURITY ALERT", str(payload["blocks"]))

    def test_format_teams_passed(self):
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.PASSED,
            passed=True,
            fail_threshold=RiskLevel.HIGH,
            violations=[],
            findings=[],
            highest_severity=None,
            risk_score=0.0,
            summary="Passed",
        )
        payload = WebhookNotifier.format_teams_payload(eval_res, "models/clean.safetensors")
        self.assertEqual(payload["themeColor"], "00FF00")
        self.assertIn("Model Passed", payload["title"])


if __name__ == "__main__":
    unittest.main()
