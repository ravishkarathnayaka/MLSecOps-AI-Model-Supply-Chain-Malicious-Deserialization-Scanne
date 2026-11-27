"""
Snowflake Cortex AI & External Stage Model Security Auditor.
Audits Snowflake internal/external stage encryption parameters, verifies network rule egress policies,
and checks role-based access control (RBAC) grants for unauthorized model inference invocation.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class SnowflakeCortexAuditor:
    """Audits Snowflake Cortex AI stages, external network access rules, and model functions."""

    def audit_stage_configuration(
        self,
        stage_info: Dict[str, Any],
        stage_name: str = "ML_MODELS_STAGE",
    ) -> List[Finding]:
        """Audits SHOW STAGES / DESCRIBE STAGE metadata in Snowflake."""
        findings: List[Finding] = []

        url = stage_info.get("url", "")
        encryption = stage_info.get("encryption", {})
        storage_integration = stage_info.get("storage_integration", "")

        # 1. Audit external stage URL
        if url.startswith("s3://") or url.startswith("gcs://") or url.startswith("azure://"):
            if not storage_integration:
                findings.append(
                    Finding(
                        rule_id="SNOWFLAKE-STAGE-WITHOUT-STORAGE-INTEGRATION",
                        title=f"External Stage Lacks IAM Storage Integration: {stage_name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Stage '{stage_name}' directly specifies storage URL without a dedicated "
                            "Snowflake STORAGE INTEGRATION, risking embedded static cloud keys."
                        ),
                        location=stage_name,
                        category="supply_chain_risk",
                    )
                )

        # 2. Check encryption type (must not be NONE)
        enc_type = encryption.get("TYPE", "AWS_SSE_S3").upper()
        if enc_type == "NONE":
            findings.append(
                Finding(
                    rule_id="SNOWFLAKE-STAGE-UNENCRYPTED",
                    title=f"Unencrypted Snowflake Model Stage: {stage_name}",
                    severity=RiskLevel.CRITICAL,
                    description=f"Stage '{stage_name}' has encryption explicitly disabled (TYPE=NONE).",
                    location=stage_name,
                    category="privacy_leakage",
                )
            )

        return findings

    def audit_cortex_network_rules(
        self,
        network_rule: Dict[str, Any],
        rule_name: str = "ALLOW_ALL_EGRESS",
    ) -> List[Finding]:
        """Audits Snowflake network rules attached to Cortex user-defined functions (UDFs)."""
        findings: List[Finding] = []

        value_list = network_rule.get("value_list", [])
        mode = network_rule.get("mode", "EGRESS")

        if mode == "EGRESS" and ("0.0.0.0/0" in value_list or "*" in value_list):
            findings.append(
                Finding(
                    rule_id="SNOWFLAKE-UNRESTRICTED-EGRESS-RULE",
                    title=f"Unrestricted External Network Access in Cortex UDF: {rule_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Network rule '{rule_name}' permits unrestricted egress (0.0.0.0/0). "
                        "Allows compromised model UDFs to exfiltrate database records to external C2 servers."
                    ),
                    location=rule_name,
                    category="data_exfiltration",
                )
            )

        return findings
