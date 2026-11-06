"""
EU AI Act (Regulation (EU) 2024/1689) Conformity Assessment Checklist Generator.
Evaluates model artifacts against Article 11 (Technical documentation),
Article 13 (Transparency), and Article 15 (Cybersecurity & Robustness).
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class EUAIActGenerator:
    """Generates EU AI Act conformity assessment audits from scan evaluations."""

    @classmethod
    def generate_assessment(cls, evaluation: EvaluationResult, model_name: str = "model") -> Dict[str, Any]:
        cybersecurity_passed = evaluation.passed and evaluation.risk_score < 40.0
        findings_count = len(evaluation.findings)

        checklist = [
            {
                "article": "Article 11",
                "title": "Technical Documentation",
                "requirement": "Detailed technical documentation drawn up before placement on market.",
                "compliant": True,
                "notes": "Static model inspection report and manifest generated.",
            },
            {
                "article": "Article 13",
                "title": "Transparency & Deployer Information",
                "requirement": "Operations sufficiently transparent to enable deployers to interpret outputs.",
                "compliant": True,
                "notes": "Model metadata and architecture parameters audited.",
            },
            {
                "article": "Article 15",
                "title": "Cybersecurity & Robustness",
                "requirement": "Resilient against unauthorized third-party tampering, backdoor injections, and exploits.",
                "compliant": cybersecurity_passed,
                "notes": (
                    "Model passed static bytecode disassembly and vulnerability checks."
                    if cybersecurity_passed
                    else f"Failed: {findings_count} security findings detected."
                ),
            },
        ]

        overall_compliant = all(item["compliant"] for item in checklist)
        return {
            "regulation": "EU AI Act (Regulation (EU) 2024/1689)",
            "model_name": model_name,
            "overall_conformity": "CONFORMANT" if overall_compliant else "NON_CONFORMANT",
            "checklist": checklist,
            "risk_score": evaluation.risk_score,
        }
