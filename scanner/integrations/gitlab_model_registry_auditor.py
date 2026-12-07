"""
GitLab ML Model Registry Security & CI Provenance Auditor.
Audits GitLab Model Registry package versions for protected branch CI provenance,
mandatory SHA-256 package file digests, and prevention of unsafe pickle uploads.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class GitLabModelRegistryAuditor:
    """Audits GitLab ML Model Registry versions and linked CI/CD job provenance."""

    def audit_model_version(
        self,
        version_info: Dict[str, Any],
        project_path: str = "group/ai-platform",
    ) -> List[Finding]:
        """Audits a GitLab Model Registry version payload."""
        findings: List[Finding] = []

        model_name = version_info.get("model_name", "unnamed")
        version = version_info.get("version", "0.0.0")
        ci_pipeline = version_info.get("ci_pipeline", {})
        artifacts = version_info.get("artifacts", [])

        ref = f"{project_path}/{model_name}@{version}"

        # 1. Verify CI build came from a protected branch/tag
        if not ci_pipeline.get("protected_ref", False):
            findings.append(
                Finding(
                    rule_id="GITLAB-UNPROTECTED-BRANCH-MODEL-PUBLISH",
                    title=f"Model Version Published from Unprotected Branch: {ref}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Model '{ref}' was uploaded from an unprotected Git ref ('{ci_pipeline.get('ref', 'unknown')}'), "
                        "bypassing CODEOWNERS and protected CI runner guarantees."
                    ),
                    location=ref,
                    category="provenance",
                )
            )

        # 2. Check artifacts for missing SHA-256 and raw pickle uploads
        for art in artifacts:
            fname = str(art.get("file_name", ""))
            if not art.get("sha256"):
                findings.append(
                    Finding(
                        rule_id="GITLAB-ARTIFACT-MISSING-SHA256",
                        title=f"Missing SHA-256 Digest on Model File: {fname}",
                        severity=RiskLevel.MEDIUM,
                        description=f"Artifact '{fname}' in '{ref}' lacks a recorded SHA-256 checksum.",
                        location=f"{ref}:{fname}",
                        category="integrity_violation",
                    )
                )
            if fname.endswith((".pkl", ".pickle")):
                findings.append(
                    Finding(
                        rule_id="GITLAB-UNSAFE-PICKLE-ARTIFACT",
                        title=f"Unsafe Pickle Artifact in GitLab Model Registry: {fname}",
                        severity=RiskLevel.HIGH,
                        description=f"Artifact '{fname}' uses executable Python pickle format; migrate to Safetensors.",
                        location=f"{ref}:{fname}",
                        category="deserialization",
                    )
                )

        return findings
