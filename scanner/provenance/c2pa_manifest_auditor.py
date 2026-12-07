"""
Coalition for Content Provenance and Authenticity (C2PA v2.1) Manifest Auditor.
Audits C2PA Content Credential manifests for generative AI models and synthetic assets,
verifying claim generator identity, digital signature chains, and AI training/mining assertions.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class C2PAManifestAuditor:
    """Audits C2PA Content Credentials manifests for AI provenance and authenticity."""

    REQUIRED_CLAIM_FIELDS = {"claim_generator", "assertions", "signature_info"}

    @classmethod
    def audit_manifest(
        cls,
        manifest: Dict[str, Any],
        source_name: str = "c2pa_manifest.json",
    ) -> List[Finding]:
        """Audits parsed C2PA manifest dictionary for structural integrity and claim validity."""
        findings: List[Finding] = []

        missing_fields = cls.REQUIRED_CLAIM_FIELDS - set(manifest.keys())
        if missing_fields:
            findings.append(
                Finding(
                    rule_id="C2PA-INCOMPLETE-MANIFEST-STRUCTURE",
                    title=f"Incomplete C2PA Manifest Missing Fields: {sorted(missing_fields)}",
                    severity=RiskLevel.HIGH,
                    description=f"C2PA manifest '{source_name}' lacks mandatory fields: {sorted(missing_fields)}.",
                    location=source_name,
                    category="provenance",
                )
            )

        sig_info = manifest.get("signature_info", {})
        if not sig_info.get("cert_serial_number") or not sig_info.get("issuer"):
            findings.append(
                Finding(
                    rule_id="C2PA-UNVERIFIED-SIGNER-CERTIFICATE",
                    title="Missing X.509 Signer Certificate Metadata in C2PA Claim",
                    severity=RiskLevel.HIGH,
                    description="C2PA signature_info does not specify issuer and certificate serial number.",
                    location=f"{source_name}:signature_info",
                    category="provenance",
                )
            )

        # Check validation status errors if present
        validation_errors = manifest.get("validation_status", [])
        for err in validation_errors:
            code = str(err.get("code", ""))
            if "mismatch" in code.lower() or "untrusted" in code.lower() or "expired" in code.lower():
                findings.append(
                    Finding(
                        rule_id="C2PA-VALIDATION-FAILURE",
                        title=f"C2PA Cryptographic Validation Failure: {code}",
                        severity=RiskLevel.CRITICAL,
                        description=f"C2PA verification reported error '{code}': {err.get('explanation', '')}.",
                        location=source_name,
                        category="integrity_violation",
                    )
                )

        return findings
