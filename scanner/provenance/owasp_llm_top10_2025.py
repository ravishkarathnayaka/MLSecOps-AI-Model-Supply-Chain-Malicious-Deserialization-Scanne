"""
OWASP Top 10 for Large Language Models (2025 Edition) Compliance Checklist Exporter.
Maps scan findings to the 10 standard LLM application security risks and evaluates
pass/fail compliance for model deployment readiness.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class OWASPLLMTop10Exporter:
    """Evaluates and exports OWASP LLM Top 10 (2025 Edition) compliance reports."""

    CATEGORIES_2025 = [
        ("LLM01:2025", "Prompt Injection", ["prompt_injection", "jailbreak"]),
        ("LLM02:2025", "Sensitive Information Disclosure", ["privacy_leakage", "data_exfiltration"]),
        ("LLM03:2025", "Supply Chain Vulnerabilities", ["supply_chain_risk", "format_validation", "deserialization"]),
        ("LLM04:2025", "Data and Model Poisoning", ["backdoor_heuristics", "adversarial_robustness"]),
        ("LLM05:2025", "Improper Output Handling", ["arbitrary_code_execution", "xss"]),
        ("LLM06:2025", "Excessive Agency", ["excessive_agency", "agentic_security"]),
        ("LLM07:2025", "System Prompt Leakage", ["prompt_leakage", "steganography"]),
        ("LLM08:2025", "Vector and Embedding Weaknesses", ["embedding_manipulation", "memory_safety"]),
        ("LLM09:2025", "Misinformation", ["model_inversion", "hallucination"]),
        ("LLM10:2025", "Unbounded Consumption", ["dos_risk", "resource_exhaustion"]),
    ]

    @classmethod
    def generate_compliance_report(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "model",
    ) -> Dict[str, Any]:
        """Generates comprehensive OWASP LLM Top 10:2025 compliance evaluation."""
        checklist: List[Dict[str, Any]] = []

        all_categories = {f.category for f in evaluation.findings}

        for cat_id, cat_title, related_tags in cls.CATEGORIES_2025:
            matched_findings = [
                f for f in evaluation.findings if f.category in related_tags
            ]
            has_critical_or_high = any(
                f.severity.value in ("CRITICAL", "HIGH") for f in matched_findings
            )
            is_compliant = not has_critical_or_high

            checklist.append(
                {
                    "category_id": cat_id,
                    "title": cat_title,
                    "status": "PASS" if is_compliant else "FAIL",
                    "findings_count": len(matched_findings),
                    "finding_rules": [f.rule_id for f in matched_findings],
                }
            )

        failed_count = sum(1 for c in checklist if c["status"] == "FAIL")
        compliance_pct = round(((10 - failed_count) / 10) * 100, 1)

        return {
            "standard": "OWASP Top 10 for Large Language Model Applications (2025)",
            "model_name": model_name,
            "overall_status": "COMPLIANT" if failed_count == 0 else "NON_COMPLIANT",
            "compliance_score_percent": compliance_pct,
            "evaluated_categories": checklist,
        }
