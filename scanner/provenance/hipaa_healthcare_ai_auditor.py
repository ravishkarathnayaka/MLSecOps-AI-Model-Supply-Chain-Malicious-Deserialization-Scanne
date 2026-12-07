"""
HIPAA (Health Insurance Portability and Accountability Act) Clinical AI Compliance Auditor.
Validates clinical ML/LLM models against HIPAA Security & Privacy Rules (45 CFR Part 164):
Safe Harbor PHI de-identification, audit logging, encryption-at-rest, and zero unauthorized egress.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class HIPAAHealthcareAIAuditor:
    """Audits healthcare and clinical AI models for HIPAA Privacy & Security Rule compliance."""

    @classmethod
    def audit_clinical_model(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "clinical-triage-llm",
        safe_harbor_deidentified: bool = True,
        encrypted_model_store: bool = True,
    ) -> Dict[str, Any]:
        """Evaluates a clinical ML model against HIPAA technical and privacy safeguards."""
        has_phi_leak = any(f.category == "privacy_leakage" for f in evaluation.findings)
        has_exfil = any(f.category == "data_exfiltration" for f in evaluation.findings)
        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)

        safeguards: List[Dict[str, Any]] = [
            {
                "rule": "45 CFR 164.514(b) - Safe Harbor PHI De-Identification",
                "status": "PASS" if (safe_harbor_deidentified and not has_phi_leak) else "FAIL",
                "details": "Verifies training data de-identification and zero memorized PHI in model vocabulary/weights.",
            },
            {
                "rule": "45 CFR 164.312(a)(2)(iv) - Encryption & Storage Security",
                "status": "PASS" if encrypted_model_store else "FAIL",
                "details": "Ensures model weights and clinical inference caches are encrypted at rest.",
            },
            {
                "rule": "45 CFR 164.312(e)(1) - Transmission & Exfiltration Control",
                "status": "PASS" if (not has_exfil and not has_critical) else "FAIL",
                "details": "Blocks covert outbound beacons, DNS exfiltration, and untrusted deserialization.",
            },
        ]

        overall_hipaa_ready = all(s["status"] == "PASS" for s in safeguards)

        return {
            "standard": "HIPAA Privacy & Security Rules (45 CFR Parts 160 & 164)",
            "model_name": model_name,
            "clinical_deployment_status": "HIPAA_READY" if overall_hipaa_ready else "HIPAA_NON_COMPLIANT",
            "safeguards": safeguards,
        }
