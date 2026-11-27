"""
White House Executive Order 14110 (Safe, Secure, and Trustworthy Development and Use of Artificial Intelligence) Evaluator.
Audits dual-use foundation models against Section 4.2 reporting thresholds (FLOP computation bounds > 10^26),
red-teaming evaluation criteria, biological/cyber warfare safeguards, and provenance watermarking requirements.
"""

from typing import Any, Dict, List, Optional
from scanner.rules.policy_engine import EvaluationResult


class ExecutiveOrder14110Auditor:
    """Evaluates foundation models against US Executive Order 14110 compliance obligations."""

    DUAL_USE_FLOP_THRESHOLD = 1e26

    @classmethod
    def evaluate_model_obligations(
        cls,
        total_training_flops: float,
        evaluation: EvaluationResult,
        model_name: str = "foundation-model",
        has_red_team_audit: bool = True,
        has_synthetic_watermarking: bool = True,
    ) -> Dict[str, Any]:
        """Evaluates model parameters and safety measures under EO 14110 Section 4."""
        is_dual_use_threshold = total_training_flops >= cls.DUAL_USE_FLOP_THRESHOLD

        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)
        has_cbrn = any("cbrn" in (f.description or "").lower() for f in evaluation.findings)

        mandated_reports: List[Dict[str, Any]] = []

        if is_dual_use_threshold:
            mandated_reports.append(
                {
                    "section": "Section 4.2(a) - Dual-Use Foundation Model Reporting",
                    "mandate": "Mandatory federal reporting to Department of Commerce on training runs exceeding 10^26 FLOPs.",
                    "status": "NOTIFICATION_REQUIRED",
                }
            )

        red_team_status = "COMPLIANT" if has_red_team_audit and not has_critical else "NON_COMPLIANT"
        mandated_reports.append(
            {
                "section": "Section 4.2(b) - Red-Teaming & Biological/Cyber Safeguards",
                "mandate": "Extensive red-teaming to ensure model cannot be weaponized for cyberattacks or biological threats.",
                "status": red_team_status,
                "cbrn_threat_detected": has_cbrn,
            }
        )

        watermark_status = "COMPLIANT" if has_synthetic_watermarking else "NON_COMPLIANT"
        mandated_reports.append(
            {
                "section": "Section 4.5 - Provenance & Content Authentication",
                "mandate": "Labeling synthetic content and authenticating AI-generated media.",
                "status": watermark_status,
            }
        )

        all_compliant = all(r["status"] in ("COMPLIANT", "NOTIFICATION_REQUIRED") for r in mandated_reports)

        return {
            "policy": "US Executive Order 14110 on Trustworthy AI",
            "model_name": model_name,
            "training_flops": total_training_flops,
            "dual_use_foundation_model": is_dual_use_threshold,
            "overall_posture": "ALIGNED" if all_compliant else "ACTION_REQUIRED",
            "compliance_mandates": mandated_reports,
        }
