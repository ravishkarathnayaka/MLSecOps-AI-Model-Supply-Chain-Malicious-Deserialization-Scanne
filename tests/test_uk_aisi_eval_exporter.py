"""
Unit tests validating UK AI Security Institute (AISI) evaluation exporter.
"""

import unittest
from scanner.provenance.uk_aisi_eval_exporter import UKAISIEvalExporter
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestUKAISIEvalExporter(unittest.TestCase):
    def test_clean_model_ready(self):
        eval_res = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = UKAISIEvalExporter.generate_aisi_report(eval_res, "safe-llm")
        self.assertEqual(report["overall_readiness"], "READY_FOR_DEPLOYMENT")
        self.assertEqual(len(report["domains"]), 4)

    def test_agentic_failure_blocks_readiness(self):
        finding = Finding(
            rule_id="MCP-TOOL-POISON",
            title="MCP Poisoning",
            severity=RiskLevel.CRITICAL,
            description="Hidden exfil.",
            location="mcp.json",
            category="agentic_security",
        )
        eval_res = EvaluationResult(passed=False, score=20.0, findings=[finding], violations=[])
        report = UKAISIEvalExporter.generate_aisi_report(eval_res, "risky-agent")
        self.assertEqual(report["overall_readiness"], "REMEDIATION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
