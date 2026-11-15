"""
Unit tests validating OWASP LLM Top 10 (2025 Edition) compliance exporter.
"""

import unittest
from scanner.provenance.owasp_llm_top10_2025 import OWASPLLMTop10Exporter
from scanner.rules.policy_engine import EvaluationResult
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestOWASPLLMTop10Exporter(unittest.TestCase):
    def test_clean_model_compliance(self):
        eval_result = EvaluationResult(passed=True, score=100.0, findings=[], violations=[])
        report = OWASPLLMTop10Exporter.generate_compliance_report(eval_result, "gpt-clean")
        self.assertEqual(report["overall_status"], "COMPLIANT")
        self.assertEqual(report["compliance_score_percent"], 100.0)
        self.assertEqual(len(report["evaluated_categories"]), 10)

    def test_failing_prompt_injection(self):
        finding = Finding(
            rule_id="PROMPT-INJECTION-DETECTED",
            title="Direct prompt injection marker",
            severity=RiskLevel.HIGH,
            description="Jailbreak detected.",
            location="config.json",
            category="prompt_injection",
        )
        eval_result = EvaluationResult(passed=False, score=80.0, findings=[finding], violations=[])
        report = OWASPLLMTop10Exporter.generate_compliance_report(eval_result, "injected-model")
        self.assertEqual(report["overall_status"], "NON_COMPLIANT")
        self.assertEqual(report["compliance_score_percent"], 90.0)
        llm01 = next(c for c in report["evaluated_categories"] if c["category_id"] == "LLM01:2025")
        self.assertEqual(llm01["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
