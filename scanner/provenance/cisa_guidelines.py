"""
CISA / NCSC Guidelines for Secure AI System Development Compliance Exporter.
Assesses model artifacts and pipelines against the four pillars:
Secure Design, Secure Development, Secure Deployment, and Secure Operation.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class CISAGuidelinesExporter:
    """Evaluates scan findings against CISA Guidelines for Secure AI System Development."""

    @classmethod
    def generate_checklist(cls, evaluation: EvaluationResult, model_name: str = "model") -> Dict[str, Any]:
        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)
        has_pickle = any("pickle" in f.rule_id.lower() for f in evaluation.findings)

        pillars = [
            {
                "pillar": "1. Secure Design",
                "focus": "Threat modeling and secure AI architecture selection",
                "compliant": not has_critical,
                "notes": "Ensures model architecture does not carry intrinsic remote execution risks.",
            },
            {
                "pillar": "2. Secure Development",
                "focus": "Supply chain security, dependency tracking, avoiding unsafe deserialization",
                "compliant": not has_pickle,
                "notes": "Requires zero-executable format migration (Safetensors) instead of Python pickle.",
            },
            {
                "pillar": "3. Secure Deployment",
                "focus": "Infrastructure hardening, model admission gates, sandboxing",
                "compliant": evaluation.passed,
                "notes": "Enforces admission controller validation before inference server deployment.",
            },
            {
                "pillar": "4. Secure Operation",
                "focus": "Continuous monitoring, logging, and audit tracking",
                "compliant": True,
                "notes": "SARIF and JSON telemetry reports exported for audit traceability.",
            },
        ]

        overall_compliant = all(p["compliant"] for p in pillars)
        return {
            "framework": "CISA/NCSC Guidelines for Secure AI System Development",
            "model_name": model_name,
            "overall_status": "ALIGNED" if overall_compliant else "UNALIGNED",
            "pillars": pillars,
        }
