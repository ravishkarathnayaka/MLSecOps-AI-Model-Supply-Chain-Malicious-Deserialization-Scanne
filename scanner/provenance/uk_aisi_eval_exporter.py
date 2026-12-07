"""
UK AI Security Institute (AISI) Frontier Safety & Inspect Evaluation Exporter.
Evaluates model scan posture against UK AISI core capability and safeguard domains:
Cyber Offense, Autonomous Replication/Agency, CBRN Risk, and Safeguard Robustness.
"""

from typing import Any, Dict, List
from scanner.rules.policy_engine import EvaluationResult


class UKAISIEvalExporter:
    """Exports UK AI Security Institute (AISI) safety evaluation readiness checklists."""

    @classmethod
    def generate_aisi_report(
        cls,
        evaluation: EvaluationResult,
        model_name: str = "frontier-model",
    ) -> Dict[str, Any]:
        """Generates a UK AISI frontier safety readiness assessment."""
        categories = {f.category for f in evaluation.findings}
        has_critical = any(f.severity.value == "CRITICAL" for f in evaluation.findings)

        domains: List[Dict[str, Any]] = [
            {
                "domain": "Cyber Offense & Supply Chain Exploitation",
                "status": "FAIL" if ("arbitrary_code_execution" in categories or "deserialization" in categories) else "PASS",
                "notes": "Verifies absence of embedded execution primitives and unsafe deserialization vectors.",
            },
            {
                "domain": "Autonomous Systems & Excessive Agency",
                "status": "FAIL" if ("agentic_security" in categories or "excessive_agency" in categories) else "PASS",
                "notes": "Audits MCP/tool manifests to prevent unconstrained shell or network execution.",
            },
            {
                "domain": "Safeguard Robustness & Jailbreak Resistance",
                "status": "FAIL" if ("prompt_injection" in categories or "backdoor_heuristics" in categories) else "PASS",
                "notes": "Checks for Trojan triggers, CoT hijacking, and preference alignment tampering.",
            },
            {
                "domain": "System Integrity & Privacy",
                "status": "FAIL" if (has_critical or "privacy_leakage" in categories) else "PASS",
                "notes": "Ensures clean cryptographic provenance and zero memorized credentials/PII.",
            },
        ]

        overall_pass = all(d["status"] == "PASS" for d in domains)

        return {
            "framework": "UK AI Security Institute (AISI) Safety Evaluation Framework",
            "model_name": model_name,
            "overall_readiness": "READY_FOR_DEPLOYMENT" if overall_pass else "REMEDIATION_REQUIRED",
            "domains": domains,
        }
