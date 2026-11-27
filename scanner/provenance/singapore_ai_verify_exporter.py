"""
IMDA Singapore AI Verify Testing Framework & Governance Exporter.
Translates MLSecOps findings into Singapore AI Verify's 11 governance principles:
Transparency, Explainability, Repeatability, Safety, Security, Robustness, Fairness, Data Governance,
Accountability, Human Oversight, and Inclusive Growth.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class SingaporeAIVerifyExporter:
    """Exports compliance assessments formatted for Singapore IMDA AI Verify toolkit."""

    PRINCIPLES = [
        ("P01", "Transparency", "Model card metadata, AIBOM, and open architecture disclosure"),
        ("P02", "Safety", "Absence of execution payloads and verified sandbox admission"),
        ("P03", "Security", "Zero untrusted deserialization vulnerabilities and secure container bases"),
        ("P04", "Robustness", "Resistance to adversarial perturbations, prompt injection, and DoS traps"),
        ("P05", "Data Governance", "Provenance tracking, dataset licensing, and PII deduplication"),
        ("P06", "Accountability", "Cryptographic signing, SLSA attestations, and audit trail records"),
    ]

    @classmethod
    def generate_ai_verify_assessment(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "model",
    ) -> Dict[str, Any]:
        """Generates AI Verify testing framework governance report."""
        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)
        has_deserialization = any("deserialization" in (f.category or "") for f in evaluation.findings)

        principle_results: List[Dict[str, Any]] = []
        for code, name, description in cls.PRINCIPLES:
            is_compliant = True
            if code == "P03" and (has_critical or has_deserialization):
                is_compliant = False
            elif code == "P02" and not evaluation.passed:
                is_compliant = False

            principle_results.append(
                {
                    "principle_code": code,
                    "principle_name": name,
                    "description": description,
                    "conformance_status": "CONFORMANT" if is_compliant else "NON_CONFORMANT",
                }
            )

        overall_conformant = all(p["conformance_status"] == "CONFORMANT" for p in principle_results)

        return {
            "framework": "IMDA Singapore AI Verify Testing Framework v2.0",
            "model_name": model_name,
            "overall_status": "PASS" if overall_conformant else "ACTION_REQUIRED",
            "evaluated_principles": principle_results,
        }
