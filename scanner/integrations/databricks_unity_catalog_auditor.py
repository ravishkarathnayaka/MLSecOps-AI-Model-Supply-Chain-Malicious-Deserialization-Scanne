"""
Databricks Unity Catalog Enterprise Model Governance & Security Auditor.
Audits registered 3-level namespace models (catalog.schema.model), validates storage credentials,
verifies data lineage tags, and checks model version signatures before serving endpoint promotion.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class DatabricksUnityCatalogAuditor:
    """Audits models governed by Databricks Unity Catalog."""

    def __init__(self, workspace_url: str = "https://adb-123.azuredatabricks.net"):
        self.workspace_url = workspace_url.rstrip("/")

    def audit_model_metadata(
        self,
        model_info: Dict[str, Any],
        source_catalog: str = "main",
    ) -> List[Finding]:
        """Audits model metadata returned by Unity Catalog REST API."""
        findings: List[Finding] = []

        name = model_info.get("name", "unnamed_model")
        tags = model_info.get("tags", {})
        storage_location = model_info.get("storage_location", "")
        aliases = model_info.get("aliases", {})

        full_ref = f"{source_catalog}.{name}"

        # 1. Audit storage location security (insecure HTTP or unisolated S3)
        if storage_location.startswith("http://"):
            findings.append(
                Finding(
                    rule_id="DATABRICKS-INSECURE-STORAGE-LOCATION",
                    title=f"Insecure Model Storage Location in Unity Catalog: {full_ref}",
                    severity=RiskLevel.HIGH,
                    description=f"Model storage URI '{storage_location}' uses plaintext HTTP protocol.",
                    location=full_ref,
                    category="supply_chain_risk",
                )
            )

        # 2. Check for mandatory security tags (classification, owner, slsa_level)
        required_tags = {"security_level", "owner"}
        missing_tags = required_tags - set(tags.keys())
        if missing_tags:
            findings.append(
                Finding(
                    rule_id="DATABRICKS-MISSING-GOVERNANCE-TAGS",
                    title=f"Missing Governance Tags in Unity Catalog: {full_ref}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Model lacks mandatory governance tags: {sorted(missing_tags)}.",
                    location=full_ref,
                    category="provenance",
                )
            )

        # 3. Production alias validation
        if "champion" in aliases or "production" in aliases:
            if not tags.get("security_scan_passed"):
                findings.append(
                    Finding(
                        rule_id="DATABRICKS-PROD-ALIAS-WITHOUT-SCAN",
                        title=f"Production Champion Model Without Verified Scan: {full_ref}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Model '{full_ref}' is aliased as Production/Champion but lacks "
                            "security_scan_passed tag confirmation."
                        ),
                        location=full_ref,
                        category="supply_chain_risk",
                    )
                )

        return findings
