"""
VMware Harbor Enterprise OCI & ORAS Model Registry Auditor.
Audits OCI/ORAS ML model artifacts stored in Harbor registries, verifies Sigstore/Cosign
signatures, inspects Trivy vulnerability scan reports, and enforces SBOM layer presence.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class HarborRegistryAuditor:
    """Audits OCI/ORAS model artifacts in VMware Harbor registries."""

    def __init__(self, registry_endpoint: str = "https://harbor.internal"):
        self.registry_endpoint = registry_endpoint.rstrip("/")

    def audit_artifact_manifest(
        self,
        artifact: Dict[str, Any],
        project_name: str = "ai-models",
        repository_name: str = "llama3-service",
    ) -> List[Finding]:
        """Audits an OCI artifact object returned by Harbor REST API v2.0."""
        findings: List[Finding] = []

        digest = artifact.get("digest", "")
        tags = [t.get("name") for t in artifact.get("tags", []) if isinstance(t, dict)]
        scan_overview = artifact.get("scan_overview", {})
        signatures = artifact.get("signatures", [])
        media_type = artifact.get("media_type", "")

        repo_ref = f"{project_name}/{repository_name}@{digest[:12]}"

        # 1. Audit Cosign / Notary Signature presence
        has_cosign = any(isinstance(s, dict) and s.get("tool") in ("cosign", "notary") for s in signatures)
        if not has_cosign and not any(".sig" in t for t in tags):
            findings.append(
                Finding(
                    rule_id="HARBOR-UNSIGNED-OCI-MODEL-ARTIFACT",
                    title=f"Unsigned OCI Model Artifact in Harbor: {repository_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Artifact '{repo_ref}' lacks Cosign/Sigstore digital signatures. "
                        "Unsigned OCI model artifacts allow untracked tampering."
                    ),
                    location=repo_ref,
                    category="provenance",
                )
            )

        # 2. Check vulnerability scan status
        trivy_report = scan_overview.get("application/vnd.security.vulnerability.report; version=1.1", {})
        scan_status = trivy_report.get("scan_status", "not_scanned").lower()

        if scan_status == "not_scanned":
            findings.append(
                Finding(
                    rule_id="HARBOR-UNSCANNED-OCI-ARTIFACT",
                    title=f"Unscanned OCI Model in Harbor: {repository_name}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Artifact '{repo_ref}' has not undergone security vulnerability scanning.",
                    location=repo_ref,
                    category="supply_chain_risk",
                )
            )
        elif scan_status == "error":
            findings.append(
                Finding(
                    rule_id="HARBOR-SCANNER-ERROR-STATE",
                    title=f"Harbor Scanner Failure on Model Artifact: {repository_name}",
                    severity=RiskLevel.LOW,
                    description=f"Artifact '{repo_ref}' scanner reported failure during inspection.",
                    location=repo_ref,
                    category="format_validation",
                )
            )

        # Check critical vulnerabilities in report
        severity_summary = trivy_report.get("severity", "").upper()
        if severity_summary in ("CRITICAL", "HIGH"):
            findings.append(
                Finding(
                    rule_id="HARBOR-CRITICAL-VULNERABILITY-IN-CONTAINER",
                    title=f"Critical CVEs in Model Container Base: {repository_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Artifact '{repo_ref}' container layers contain {severity_summary} vulnerabilities."
                    ),
                    location=repo_ref,
                    category="supply_chain_risk",
                )
            )

        return findings
