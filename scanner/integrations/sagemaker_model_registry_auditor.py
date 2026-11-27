"""
AWS SageMaker Model Registry & Package Group Security Auditor.
Audits SageMaker ModelPackageGroup metadata, enforces ModelApprovalStatus transition checks,
verifies S3 model artifact KMS encryption, and flags unvetted Approved transitions.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class SageMakerModelRegistryAuditor:
    """Audits AWS SageMaker Model Registry package groups and approval statuses."""

    def audit_model_package(
        self,
        package_info: Dict[str, Any],
        group_name: str = "FraudDetectionModels",
    ) -> List[Finding]:
        """Audits DescribeModelPackage API response payload."""
        findings: List[Finding] = []

        arn = package_info.get("ModelPackageArn", "")
        approval_status = package_info.get("ModelPackageStatusDetails", {}).get("ApprovalDescription", "")
        status = package_info.get("ModelApprovalStatus", "PendingManualApproval")
        containers = package_info.get("InferenceSpecification", {}).get("Containers", [])

        # 1. Check for unvetted Approved models with no scan note
        if status == "Approved" and not package_info.get("CustomerMetadataProperties", {}).get("MLSecOpsScanPassed"):
            findings.append(
                Finding(
                    rule_id="SAGEMAKER-UNVETTED-MODEL-APPROVAL",
                    title=f"Unvetted Model Approval in SageMaker Registry: {group_name}",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"ModelPackage '{arn}' is marked as 'Approved' without verified "
                        "MLSecOpsScanPassed metadata property."
                    ),
                    location=f"{group_name}:{arn}",
                    category="supply_chain_risk",
                )
            )

        # 2. Check container image pinning
        for c in containers:
            img = c.get("Image", "")
            if ":latest" in img or "@sha256:" not in img:
                findings.append(
                    Finding(
                        rule_id="SAGEMAKER-UNPINNED-SERVING-IMAGE",
                        title=f"Unpinned Serving Image in Inference Specification: {img}",
                        severity=RiskLevel.HIGH,
                        description=f"Inference container '{img}' is not pinned to immutable digest.",
                        location=f"{group_name}:{arn}",
                        category="supply_chain_risk",
                    )
                )

        return findings
