"""
OASIS Common Security Advisory Framework (CSAF 2.0) security advisory generator.
Produces standardized, machine-readable CSAF 2.0 JSON advisories documenting
deserialization and supply chain vulnerabilities found in AI model artifacts.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding


class CSAF2Generator:
    """Generates OASIS CSAF 2.0 security advisories for AI vulnerabilities."""

    CSAF_SCHEMA = "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json"

    def __init__(self, publisher_name: str = "MLSecOps CSIRT", publisher_org: str = "Enterprise MLSecOps"):
        self.publisher_name = publisher_name
        self.publisher_org = publisher_org

    def generate_advisory(
        self,
        tracking_id: str,
        title: str,
        findings: List[Finding],
        model_product_id: str = "ML-PROD-001",
        model_name: str = "ai_model",
    ) -> Dict[str, Any]:
        """Generates a valid CSAF 2.0 advisory document."""
        now_iso = datetime.now(timezone.utc).isoformat()

        vulnerabilities: List[Dict[str, Any]] = []
        for idx, f in enumerate(findings, start=1):
            vuln_obj: Dict[str, Any] = {
                "cve": f"CVE-2026-ML-{idx:04d}",
                "title": f.title,
                "notes": [
                    {
                        "category": "description",
                        "title": "Finding Detail",
                        "text": f.description,
                    }
                ],
                "product_status": {
                    "known_affected": [model_product_id],
                },
                "scores": [
                    {
                        "cvss_v3": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8 if f.severity.value == "CRITICAL" else 7.5,
                            "baseSeverity": f.severity.value,
                        }
                    }
                ],
                "remediations": [
                    {
                        "category": "mitigation",
                        "details": f"Remediate rule '{f.rule_id}' at location '{f.location}'.",
                    }
                ],
            }
            vulnerabilities.append(vuln_obj)

        doc: Dict[str, Any] = {
            "$schema": self.CSAF_SCHEMA,
            "document": {
                "category": "csaf_security_advisory",
                "csaf_version": "2.0",
                "title": title,
                "publisher": {
                    "category": "vendor",
                    "name": self.publisher_name,
                    "namespace": "https://mlsecops.security.local",
                },
                "tracking": {
                    "id": tracking_id,
                    "status": "final",
                    "version": "1.0.0",
                    "initial_release_date": now_iso,
                    "current_release_date": now_iso,
                    "generator": {
                        "engine": {
                            "name": "MLSecOps AI Supply Chain Scanner",
                            "version": "2.0.0",
                        }
                    },
                },
            },
            "product_tree": {
                "full_product_names": [
                    {
                        "product_id": model_product_id,
                        "name": f"AI Model: {model_name}",
                    }
                ]
            },
            "vulnerabilities": vulnerabilities,
        }

        return doc
