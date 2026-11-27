"""
ISO/IEC 23894:2023 (Information technology - Artificial intelligence - Guidance on risk management) Exporter.
Translates static security findings and supply chain posture into ISO 23894 AI risk treatment profiles:
Risk Assessment, Risk Treatment, Monitoring & Review, and Continual Improvement.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class ISO23894RiskManager:
    """Evaluates scan findings against ISO/IEC 23894:2023 AI Risk Management guidelines."""

    @classmethod
    def generate_risk_treatment_profile(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "model",
    ) -> Dict[str, Any]:
        """Generates an ISO/IEC 23894 compliant AI risk profile."""
        critical_count = sum(1 for f in evaluation.findings if f.severity.value == "CRITICAL")
        high_count = sum(1 for f in evaluation.findings if f.severity.value == "HIGH")

        risk_level = "VERY_HIGH" if critical_count > 0 else ("HIGH" if high_count > 0 else "LOW")

        clauses = [
            {
                "clause": "Clause 6.2 - Risk Identification",
                "focus": "Identification of model serialization vulnerabilities and supply chain vectors",
                "status": "COMPLETED",
                "findings_identified": len(evaluation.findings),
            },
            {
                "clause": "Clause 6.3 - Risk Analysis",
                "focus": "CVSS-aligned threat classification and execution path impact evaluation",
                "status": "COMPLETED",
                "critical_risks": critical_count,
                "high_risks": high_count,
            },
            {
                "clause": "Clause 6.4 - Risk Treatment",
                "focus": "Remediation via format migration (Safetensors), weight sanitization, admission gating",
                "status": "ACTION_REQUIRED" if not evaluation.passed else "CONTROLLED",
            },
            {
                "clause": "Clause 7.2 - Monitoring & Review",
                "focus": "Continuous CI/CD verification and runtime admission auditing",
                "status": "ENABLED",
            },
        ]

        return {
            "standard": "ISO/IEC 23894:2023",
            "model_name": model_name,
            "residual_risk_level": risk_level,
            "overall_conformity": "COMPLIANT" if evaluation.passed else "NON_COMPLIANT",
            "risk_clauses": clauses,
        }
