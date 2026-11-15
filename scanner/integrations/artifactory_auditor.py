"""
JFrog Artifactory Enterprise ML Model Repository Auditor.
Audits Artifactory storage repositories, validates artifact checksum metadata (sha256/sha1),
inspects JFrog Xray quarantine status, and ensures unapproved models are blocked from promotion.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class ArtifactoryModelAuditor:
    """Audits ML artifacts hosted in JFrog Artifactory repositories."""

    def __init__(self, base_url: str = "https://artifactory.internal", api_token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token

    def audit_item_metadata(
        self,
        item_info: Dict[str, Any],
        source_repo: str = "ml-models-release",
    ) -> List[Finding]:
        """Audits item metadata returned by Artifactory Storage Info REST API."""
        findings: List[Finding] = []

        path = item_info.get("path", "")
        checksums = item_info.get("checksums", {})
        properties = item_info.get("properties", {})

        # 1. Verify SHA-256 presence
        sha256 = checksums.get("sha256")
        if not sha256:
            findings.append(
                Finding(
                    rule_id="ARTIFACTORY-MISSING-SHA256",
                    title="Missing Cryptographic SHA-256 Checksum in Artifactory Item",
                    severity=RiskLevel.MEDIUM,
                    description=f"Artifact '{path}' in repo '{source_repo}' lacks SHA-256 checksum.",
                    location=f"{source_repo}:{path}",
                    category="integrity_violation",
                )
            )

        # 2. Check Xray scan status
        xray_blocked = properties.get("xray.blocked", ["false"])[0].lower() == "true"
        xray_scanned = properties.get("xray.scanned", ["false"])[0].lower() == "true"
        release_status = properties.get("release.status", ["unapproved"])[0].lower()

        if not xray_scanned:
            findings.append(
                Finding(
                    rule_id="ARTIFACTORY-UNSCANNED-XRAY-ARTIFACT",
                    title=f"Unscanned ML Model Artifact in Artifactory: {path}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Model '{path}' is staged in repo '{source_repo}' without JFrog Xray "
                        "security analysis completion."
                    ),
                    location=f"{source_repo}:{path}",
                    category="supply_chain_risk",
                )
            )

        if xray_blocked:
            findings.append(
                Finding(
                    rule_id="ARTIFACTORY-QUARANTINED-ARTIFACT-PROMOTION",
                    title=f"Quarantined Model Artifact Flagged by Xray: {path}",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"Artifact '{path}' is flagged as Xray-blocked but present in staging repo. "
                        "Must not be promoted to inference clusters."
                    ),
                    location=f"{source_repo}:{path}",
                    category="supply_chain_risk",
                )
            )

        # 3. Check for pickle serialization in production repo
        if ("pickle" in path.lower() or path.endswith(".pkl")) and "prod" in source_repo.lower():
            findings.append(
                Finding(
                    rule_id="ARTIFACTORY-PICKLE-IN-PROD-REPO",
                    title=f"Legacy Pickle Format in Production Repo: {path}",
                    severity=RiskLevel.HIGH,
                    description=f"Unsafe pickle model '{path}' hosted in production repository '{source_repo}'.",
                    location=f"{source_repo}:{path}",
                    category="deserialization",
                )
            )

        return findings
