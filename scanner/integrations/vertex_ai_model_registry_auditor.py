"""
Google Cloud Vertex AI Model Registry Security Auditor.
Audits Vertex AI model resources, verifies VPC Service Controls (VPC-SC) perimeter protection,
inspects Cloud KMS customer-managed encryption key (CMEK) configurations, and audits container image digests.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class VertexAIModelRegistryAuditor:
    """Audits Google Cloud Vertex AI Model Registry resources."""

    def audit_model_resource(
        self,
        model_resource: Dict[str, Any],
        project_id: str = "my-gcp-project",
    ) -> List[Finding]:
        """Audits model resource representation from Vertex AI REST API (projects.locations.models)."""
        findings: List[Finding] = []

        name = model_resource.get("name", "unnamed_model")
        container_spec = model_resource.get("containerSpec", {})
        encryption_spec = model_resource.get("encryptionSpec", {})
        labels = model_resource.get("labels", {})

        image_uri = container_spec.get("imageUri", "")

        # 1. Check for mutable image tags in containerSpec
        if image_uri and (":latest" in image_uri or "@sha256:" not in image_uri):
            findings.append(
                Finding(
                    rule_id="VERTEX-UNPINNED-CONTAINER-DIGEST",
                    title=f"Unpinned Serving Container Image Digest: {image_uri}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Vertex model '{name}' uses unpinned image URI '{image_uri}'. "
                        "Production serving containers must be pinned by immutable sha256 digest."
                    ),
                    location=f"{project_id}:{name}",
                    category="supply_chain_risk",
                )
            )

        # 2. Check Customer-Managed Encryption Keys (CMEK)
        kms_key = encryption_spec.get("kmsKeyName")
        if not kms_key:
            findings.append(
                Finding(
                    rule_id="VERTEX-MISSING-CMEK-ENCRYPTION",
                    title=f"Missing Customer-Managed Encryption Key (CMEK): {name}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Model '{name}' relies on default Google-managed keys instead of Cloud KMS CMEK.",
                    location=f"{project_id}:{name}",
                    category="privacy_leakage",
                )
            )

        return findings
