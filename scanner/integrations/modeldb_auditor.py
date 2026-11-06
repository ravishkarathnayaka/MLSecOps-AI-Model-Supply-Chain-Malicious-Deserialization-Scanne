"""
ModelDB (Verta.ai) Artifact Lineage and Model Version Security Auditor.
Validates registered models, dataset dependencies, and artifact metadata within ModelDB
to enforce lineage verification and supply chain provenance gates.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class ModelDBAuditor:
    """Audits ModelDB model version records, experiments, and registered artifacts."""

    def __init__(self, enforce_hash: bool = True):
        self.enforce_hash = enforce_hash

    def audit_model_version(self, version_data: Dict[str, Any], model_id: str = "model-v1") -> List[Finding]:
        findings: List[Finding] = []
        artifacts = version_data.get("artifacts", [])
        lineage = version_data.get("lineage", {})

        # Check artifacts
        for art in artifacts:
            art_type = str(art.get("artifact_type", "")).upper()
            path = art.get("path", "")
            sha256 = art.get("sha256") or art.get("checksum")

            if self.enforce_hash and not sha256:
                findings.append(
                    Finding(
                        rule_id="MODELDB-MISSING-ARTIFACT-CHECKSUM",
                        title="ModelDB Artifact Missing Cryptographic Checksum",
                        severity=RiskLevel.HIGH,
                        description=f"Artifact '{path}' in ModelDB version '{model_id}' lacks SHA-256 checksum.",
                        location=f"modeldb:{model_id}:{path}",
                        category="provenance_integrity",
                    )
                )

            # Check for legacy serialized files in model artifacts
            if art_type in ("MODEL", "WEIGHTS") and path.lower().endswith((".pt", ".bin", ".pkl")):
                findings.append(
                    Finding(
                        rule_id="MODELDB-LEGACY-PICKLE-REGISTERED",
                        title="ModelDB Registered Weights Use Legacy Pickle Serialization",
                        severity=RiskLevel.MEDIUM,
                        description=f"Artifact '{path}' uses pickle format subject to deserialization exploits.",
                        location=f"modeldb:{model_id}:{path}",
                        category="supply_chain_integrity",
                    )
                )

        # Check lineage dataset tracking
        datasets = lineage.get("datasets", [])
        if not datasets and version_data.get("status") == "PRODUCTION":
            findings.append(
                Finding(
                    rule_id="MODELDB-PRODUCTION-MISSING-LINEAGE",
                    title="Production Model Missing Dataset Lineage in ModelDB",
                    severity=RiskLevel.HIGH,
                    description=f"Production model '{model_id}' does not link to verified training datasets.",
                    location=f"modeldb:{model_id}",
                    category="governance_compliance",
                )
            )

        return findings
