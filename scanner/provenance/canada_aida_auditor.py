"""
Canada Artificial Intelligence and Data Act (AIDA) High-Impact AI Compliance Auditor.
Evaluates high-impact AI systems for risk mitigation documentation, bias/harm monitoring,
anonymized data governance, and public plain-language transparency disclosures.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class CanadaAIDAAuditor:
    """Evaluates AI artifacts against Canada AIDA high-impact system compliance obligations."""

    @classmethod
    def generate_aida_assessment(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "high-impact-model",
        is_high_impact: bool = True,
        has_plain_language_disclosure: bool = True,
    ) -> Dict[str, Any]:
        """Generates Canada AIDA compliance readiness report."""
        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)
        has_privacy = any(f.category == "privacy_leakage" for f in evaluation.findings)

        obligations: List[Dict[str, Any]] = [
            {
                "obligation": "AIDA Sec. 6 - Anonymized Data Governance",
                "compliant": not has_privacy,
                "notes": "Ensures no memorized personal identifiers remain in model weights or tokenizers.",
            },
            {
                "obligation": "AIDA Sec. 8 - Harm & Risk Mitigation Measures",
                "compliant": evaluation.passed and not has_critical,
                "notes": "Requires verified absence of critical security and exploitation vulnerabilities.",
            },
            {
                "obligation": "AIDA Sec. 11 - Public Plain-Language Description",
                "compliant": has_plain_language_disclosure,
                "notes": "Model card and intended use limitations must be published transparently.",
            },
        ]

        overall_compliant = all(o["compliant"] for o in obligations)

        return {
            "regulation": "Canada Artificial Intelligence and Data Act (AIDA)",
            "model_name": model_name,
            "high_impact_classification": is_high_impact,
            "overall_status": "COMPLIANT" if overall_compliant else "NON_COMPLIANT",
            "obligations": obligations,
        }
