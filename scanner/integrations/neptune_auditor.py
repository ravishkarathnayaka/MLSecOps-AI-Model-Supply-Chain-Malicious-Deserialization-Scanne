"""
Neptune.ai Model Registry Security and Lineage Auditor.
Audits model versions, stages (staging, production), lineage tags, and artifact hashes
logged in Neptune.ai to prevent unverified or vulnerable checkpoints from production promotion.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class NeptuneModelAuditor:
    """Audits model versions and metadata tracked within Neptune.ai model registry."""

    def __init__(self, require_safetensors: bool = False):
        self.require_safetensors = require_safetensors

    def audit_model_version(self, model_version_record: Dict[str, Any], model_id: str = "MOD-1") -> List[Finding]:
        findings: List[Finding] = []
        stage = str(model_version_record.get("stage", "")).lower()
        artifacts = model_version_record.get("artifacts", [])
        tags = [str(t).lower() for t in model_version_record.get("tags", [])]

        # 1. Check for quarantined / unverified tags
        if "quarantined" in tags or "failed_scan" in tags:
            findings.append(
                Finding(
                    rule_id="NEPTUNE-TAGGED-QUARANTINED",
                    title="Model Marked as Quarantined in Neptune.ai",
                    severity=RiskLevel.CRITICAL,
                    description=f"Neptune model version '{model_id}' carries a quarantine or failed scan tag.",
                    location=f"neptune:{model_id}",
                    category="policy_gate",
                )
            )

        # 2. Check artifacts for production stage
        for art in artifacts:
            name = str(art.get("name", "")).lower()
            sha256 = art.get("sha256") or art.get("hash")

            # Missing cryptographic digest
            if not sha256:
                findings.append(
                    Finding(
                        rule_id="NEPTUNE-MISSING-ARTIFACT-DIGEST",
                        title=f"Neptune Artifact Lacks Cryptographic SHA-256 Digest ({name})",
                        severity=RiskLevel.HIGH,
                        description=f"Artifact entry '{name}' is missing verifiable checksum.",
                        location=f"neptune:{model_id}:{name}",
                        category="provenance_integrity",
                    )
                )

            # In production stage, flag legacy pickle files
            if stage in ("production", "prod") and name.endswith((".pkl", ".pickle", ".pt", ".bin")):
                findings.append(
                    Finding(
                        rule_id="NEPTUNE-PROD-LEGACY-DESERIALIZATION",
                        title="Legacy Pickle Artifact Promoted to Production in Neptune",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Model '{model_id}' is in stage '{stage}' but contains vulnerable "
                            f"pickle serialized artifact '{name}'."
                        ),
                        location=f"neptune:{model_id}:{name}",
                        category="supply_chain_integrity",
                    )
                )

        return findings
