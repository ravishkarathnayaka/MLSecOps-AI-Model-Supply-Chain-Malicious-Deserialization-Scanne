"""
CycloneDX 1.6 Machine Learning Bill of Materials (ML-BOM) generator.
Generates compliant CycloneDX 1.6 JSON documents specifying machine-learning-model components,
model parameters, training datasets, governance properties, and vulnerability findings.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding


class CycloneDXMLGenerator:
    """Generates CycloneDX 1.6 ML-BOM JSON documents."""

    CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"

    def __init__(self, serial_prefix: str = "urn:uuid:"):
        self.serial_prefix = serial_prefix

    def generate_ml_bom(
        self,
        model_name: str,
        version: str = "1.0.0",
        model_type: str = "machine-learning-model",
        sha256_hash: str = "",
        dataset_name: Optional[str] = None,
        hyperparameters: Optional[Dict[str, Any]] = None,
        findings: Optional[List[Finding]] = None,
    ) -> Dict[str, Any]:
        """Builds CycloneDX 1.6 ML-BOM dictionary."""
        bom_uuid = str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()

        model_component: Dict[str, Any] = {
            "type": model_type,
            "name": model_name,
            "version": version,
            "bom-ref": f"pkg:ml/{model_name}@{version}",
            "modelCard": {
                "modelParameters": {
                    "approach": {"type": "supervised"},
                    "task": "inference",
                    "hyperparameters": hyperparameters or {},
                },
                "quantitativeAnalysis": {
                    "performanceMetrics": [],
                },
            },
        }

        if sha256_hash:
            model_component["hashes"] = [{"alg": "SHA-256", "content": sha256_hash}]

        components = [model_component]

        # Add dataset component if provided
        if dataset_name:
            components.append(
                {
                    "type": "data",
                    "name": dataset_name,
                    "bom-ref": f"pkg:data/{dataset_name}",
                    "data": {"type": "dataset"},
                }
            )

        # Map findings to CycloneDX vulnerabilities
        vulnerabilities = []
        if findings:
            for f in findings:
                vulnerabilities.append(
                    {
                        "bom-ref": str(uuid.uuid4()),
                        "id": f.rule_id,
                        "description": f.description,
                        "analysis": {
                            "state": "in_triage",
                            "justification": f.title,
                        },
                        "affects": [{"ref": f"pkg:ml/{model_name}@{version}"}],
                        "ratings": [
                            {
                                "severity": f.severity.value.lower(),
                                "method": "other",
                            }
                        ],
                    }
                )

        bom: Dict[str, Any] = {
            "$schema": self.CYCLONEDX_SCHEMA,
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"{self.serial_prefix}{bom_uuid}",
            "version": 1,
            "metadata": {
                "timestamp": now_iso,
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "MLSecOps-Scanner",
                            "version": "2.0.0",
                        }
                    ]
                },
                "component": model_component,
            },
            "components": components,
        }

        if vulnerabilities:
            bom["vulnerabilities"] = vulnerabilities

        return bom
