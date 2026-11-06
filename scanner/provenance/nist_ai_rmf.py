"""
NIST AI Risk Management Framework (NIST AI RMF 1.0) Compliance Report Generator.
Maps model inspection findings and cryptographic provenance records to NIST AI RMF core functions:
GOVERN, MAP, MEASURE, and MANAGE.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class NISTRMFGenerator:
    """Generates NIST AI RMF 1.0 compliance reports from scan evaluations."""

    CORE_MAPPINGS = {
        "deserialization_injection": {"subcat": "MANAGE-1.3", "function": "MANAGE", "desc": "Risks from third-party AI components are identified and managed."},
        "prompt_injection_backdoor": {"subcat": "MEASURE-2.6", "function": "MEASURE", "desc": "AI system is evaluated for adversarial robustness and vulnerabilities."},
        "provenance_integrity": {"subcat": "MAP-1.5", "function": "MAP", "desc": "Cryptographic integrity and supply chain provenance are established."},
        "license_compliance": {"subcat": "GOVERN-1.2", "function": "GOVERN", "desc": "Legal and regulatory compliance obligations are documented."},
    }

    @classmethod
    def generate_report(cls, evaluation: EvaluationResult, model_name: str = "model") -> Dict[str, Any]:
        mapped_controls = []
        covered_functions = set()

        for f in evaluation.findings:
            cat = getattr(f, "category", "general")
            ctrl = cls.CORE_MAPPINGS.get(cat, {"subcat": "MANAGE-2.4", "function": "MANAGE", "desc": "Residual AI risks are documented."})
            mapped_controls.append({
                "subcat": ctrl["subcat"],
                "function": ctrl["function"],
                "finding_rule_id": f.rule_id,
                "severity": f.severity.value,
                "description": ctrl["desc"],
            })
            covered_functions.add(ctrl["function"])

        compliance_status = "COMPLIANT" if evaluation.passed else "NON_COMPLIANT"
        return {
            "framework": "NIST AI RMF 1.0",
            "model_identifier": model_name,
            "status": compliance_status,
            "overall_risk_score": evaluation.risk_score,
            "evaluated_functions": list(covered_functions),
            "control_evaluations": mapped_controls,
        }
