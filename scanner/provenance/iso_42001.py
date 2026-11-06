"""
ISO/IEC 42001:2023 Artificial Intelligence Management System (AIMS) Compliance Exporter.
Maps model verification findings to ISO 42001 Clause 6 (AI Risk Assessment),
Clause 8 (AI Risk Treatment), and Annex A.8 (AI System Lifecycle & Third-party Verification).
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class ISO42001Exporter:
    """Generates ISO/IEC 42001 compliance audit records from scan results."""

    @classmethod
    def export_audit(cls, evaluation: EvaluationResult, model_id: str = "model") -> Dict[str, Any]:
        risk_level = "LOW"
        if evaluation.risk_score >= 70:
            risk_level = "HIGH"
        elif evaluation.risk_score >= 30:
            risk_level = "MEDIUM"

        controls = [
            {
                "control_id": "A.8.2",
                "title": "AI System Lifecycle - Acquisition & Third-party Components",
                "status": "PASS" if evaluation.passed else "FAIL",
                "evidence": f"Scanned model artifact '{model_id}' for supply chain vulnerabilities.",
            },
            {
                "control_id": "A.8.4",
                "title": "AI System Verification & Validation",
                "status": "PASS" if evaluation.passed else "FAIL",
                "evidence": "Conducted static disassembly and memory bounds validation.",
            },
            {
                "control_id": "A.6.3",
                "title": "Data and Model Provenance",
                "status": "PASS" if evaluation.risk_score < 50 else "WARNING",
                "evidence": "Audited cryptographic provenance and hash consistency.",
            },
        ]

        return {
            "standard": "ISO/IEC 42001:2023 AIMS",
            "model_id": model_id,
            "overall_status": "CONFORMANT" if evaluation.passed else "NON_CONFORMANT",
            "assessed_risk_level": risk_level,
            "controls": controls,
        }
