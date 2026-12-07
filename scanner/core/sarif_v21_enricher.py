"""
SARIF v2.1.0 Security Metadata Enricher.
Enriches scanner findings with CWE identifiers, MITRE ATLAS technique tags,
security-severity numeric scores for GitHub Code Scanning, and automated remediation notes.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding


class SARIFv21Enricher:
    """Enriches Findings into GitHub Code Scanning compliant SARIF v2.1.0 runs."""

    CATEGORY_CWE_MAP = {
        "deserialization": ("CWE-502", "AML.T0048"),
        "arbitrary_code_execution": ("CWE-94", "AML.T0048"),
        "native_code_injection": ("CWE-94", "AML.T0010"),
        "prompt_injection": ("CWE-74", "AML.T0051"),
        "privacy_leakage": ("CWE-200", "AML.T0040"),
        "data_exfiltration": ("CWE-201", "AML.T0024"),
        "memory_safety": ("CWE-119", "AML.T0029"),
        "dos_risk": ("CWE-400", "AML.T0029"),
        "supply_chain_risk": ("CWE-1357", "AML.T0010"),
        "backdoor_heuristics": ("CWE-506", "AML.T0018"),
        "agentic_security": ("CWE-285", "AML.T0052"),
        "side_channel_attack": ("CWE-208", "AML.T0040"),
    }

    SEVERITY_TO_SARIF_LEVEL = {
        "CRITICAL": ("error", "9.5"),
        "HIGH": ("error", "8.0"),
        "MEDIUM": ("warning", "5.5"),
        "LOW": ("note", "2.5"),
        "INFO": ("note", "1.0"),
    }

    @classmethod
    def build_enriched_sarif(
        cls,
        findings: List[Finding],
        tool_version: str = "2.1.0",
    ) -> Dict[str, Any]:
        """Generates a SARIF v2.1.0 log with CWE and MITRE ATLAS properties."""
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in findings:
            cwe, atlas_id = cls.CATEGORY_CWE_MAP.get(f.category or "", ("CWE-693", "AML.T0010"))
            sarif_level, sec_score = cls.SEVERITY_TO_SARIF_LEVEL.get(f.severity.value, ("warning", "5.0"))

            if f.rule_id not in rules_by_id:
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id,
                    "shortDescription": {"text": f.title},
                    "properties": {
                        "security-severity": sec_score,
                        "tags": ["security", "mlsecops", cwe, atlas_id],
                    },
                }

            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": sarif_level,
                    "message": {"text": f.description},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.location},
                            }
                        }
                    ],
                    "properties": {
                        "cwe": cwe,
                        "mitre_atlas": atlas_id,
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "MLSecOps-Scanner",
                            "version": tool_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
