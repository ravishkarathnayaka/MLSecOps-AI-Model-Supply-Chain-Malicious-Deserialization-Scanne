"""
MITRE ATLAS (Adversarial Threat Landscape for AI Systems) v4 Threat Coverage Mapper.
Maps static scanner findings and policy evaluation outcomes to the MITRE ATLAS matrix,
calculating threat tactic coverage and matrix risk severity heatmaps.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding


class MITREATLASv4Mapper:
    """Maps security findings to MITRE ATLAS v4 tactics and techniques."""

    ATLAS_TACTICS = {
        "TA0001": "Reconnaissance",
        "TA0002": "Resource Development",
        "TA0003": "Initial Access",
        "TA0004": "Execution",
        "TA0005": "Persistence",
        "TA0006": "Defense Evasion",
        "TA0007": "Discovery",
        "TA0008": "Collection",
        "TA0009": "ML Attack Staging",
        "TA0010": "Exfiltration",
        "TA0011": "Impact",
    }

    TECHNIQUE_MAPPING = {
        "deserialization": ("AML.T0048", "User Execution of AI Artifact", "TA0004"),
        "native_code_injection": ("AML.T0010", "ML Supply Chain Compromise", "TA0003"),
        "arbitrary_code_execution": ("AML.T0048", "User Execution of AI Artifact", "TA0004"),
        "backdoor_heuristics": ("AML.T0018", "Backdoor ML Model", "TA0005"),
        "adversarial_robustness": ("AML.T0043", "Craft Adversarial Data", "TA0009"),
        "prompt_injection": ("AML.T0051", "LLM Prompt Injection", "TA0004"),
        "privacy_leakage": ("AML.T0040", "ML Model Inversion", "TA0008"),
        "data_exfiltration": ("AML.T0024", "Exfiltration via ML Artifact", "TA0010"),
        "side_channel_attack": ("AML.T0040", "ML Model Inversion", "TA0008"),
        "dos_risk": ("AML.T0029", "Denial of ML Service", "TA0011"),
        "excessive_agency": ("AML.T0052", "LLM Agent Tool Hijacking", "TA0004"),
        "supply_chain_risk": ("AML.T0010", "ML Supply Chain Compromise", "TA0003"),
        "steganography": ("AML.T0024", "Exfiltration via ML Artifact", "TA0010"),
    }

    @classmethod
    def map_findings_to_atlas(cls, findings: List[Finding]) -> Dict[str, Any]:
        """Maps findings to MITRE ATLAS tactics and generates risk distribution."""
        techniques_detected: Dict[str, Dict[str, Any]] = {}
        tactics_affected: Dict[str, int] = {t: 0 for t in cls.ATLAS_TACTICS.keys()}

        for f in findings:
            cat = f.category or "deserialization"
            mapping = cls.TECHNIQUE_MAPPING.get(cat, ("AML.T0010", "ML Supply Chain Compromise", "TA0003"))
            tech_id, tech_name, tactic_id = mapping

            if tech_id not in techniques_detected:
                techniques_detected[tech_id] = {
                    "technique_id": tech_id,
                    "name": tech_name,
                    "tactic_id": tactic_id,
                    "tactic_name": cls.ATLAS_TACTICS.get(tactic_id, "Unknown"),
                    "finding_count": 0,
                    "severities": [],
                }

            techniques_detected[tech_id]["finding_count"] += 1
            techniques_detected[tech_id]["severities"].append(f.severity.value)
            tactics_affected[tactic_id] = tactics_affected.get(tactic_id, 0) + 1

        return {
            "framework": "MITRE ATLAS v4.0",
            "total_techniques_flagged": len(techniques_detected),
            "tactics_heatmap": {
                cls.ATLAS_TACTICS[t]: count for t, count in tactics_affected.items() if count > 0
            },
            "detected_techniques": list(techniques_detected.values()),
        }
