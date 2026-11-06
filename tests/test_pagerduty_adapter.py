"""
Unit tests validating PagerDuty Events v2 adapter payload construction.
"""

import unittest
from admission_gate.pagerduty_adapter import PagerDutyAdapter
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.policy_engine import AdmissionVerdict, EvaluationResult, PolicyViolation


class TestPagerDutyAdapter(unittest.TestCase):
    def setUp(self):
        self.adapter = PagerDutyAdapter(routing_key="test-key-1234")

    def test_build_event_payload(self):
        f = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-REDUCE",
            title="Pickle Code Execution",
            severity=RiskLevel.CRITICAL,
            description="Malicious opcode payload",
            location="trojan.pt",
        )
        viol = PolicyViolation(finding=f, threshold=RiskLevel.HIGH, message="Violation")
        eval_res = EvaluationResult(
            verdict=AdmissionVerdict.FAILED,
            passed=False,
            fail_threshold=RiskLevel.HIGH,
            violations=[viol],
            findings=[f],
            highest_severity=RiskLevel.CRITICAL,
            risk_score=99.0,
            summary="Failed",
        )

        payload = self.adapter.build_event_payload(eval_res, "/models/trojan.pt")
        self.assertEqual(payload["routing_key"], "test-key-1234")
        self.assertEqual(payload["event_action"], "trigger")
        self.assertEqual(payload["dedup_key"], "mlsecops:/models/trojan.pt")
        self.assertEqual(payload["payload"]["severity"], "critical")
        self.assertIn("trojan.pt", payload["payload"]["summary"])
        self.assertEqual(payload["payload"]["custom_details"]["top_rule"], "ARBITRARY-CODE-EXECUTION-REDUCE")


if __name__ == "__main__":
    unittest.main()
