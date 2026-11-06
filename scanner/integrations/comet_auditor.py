"""
Comet.ml Model Registry Security Auditor.
Audits registered models, remote asset links, and status tags within Comet.ml
to guarantee supply chain integrity and prevent unauthenticated weight promotion.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class CometModelAuditor:
    """Audits Comet.ml model registry entries, assets, and remote links."""

    ALLOWED_REMOTE_SCHEMES = {"https", "s3", "gs"}

    def __init__(self, enforce_tls: bool = True):
        self.enforce_tls = enforce_tls

    def audit_model_details(self, model_data: Dict[str, Any], model_name: str = "comet-model") -> List[Finding]:
        findings: List[Finding] = []
        assets = model_data.get("assets", [])
        status = str(model_data.get("status", "")).lower()

        # Check for assets with insecure HTTP or untrusted schemes
        for asset in assets:
            remote_uri = asset.get("remoteUri") or asset.get("link")
            file_name = asset.get("fileName", "unknown")

            if remote_uri:
                parsed = urlparse(remote_uri)
                if parsed.scheme == "http" and self.enforce_tls:
                    findings.append(
                        Finding(
                            rule_id="COMET-INSECURE-HTTP-ASSET-LINK",
                            title="Insecure Plaintext HTTP Link for Model Asset in Comet.ml",
                            severity=RiskLevel.HIGH,
                            description=f"Asset '{file_name}' points to insecure HTTP link: {remote_uri}",
                            location=f"comet:{model_name}:{file_name}",
                            category="transport_security",
                        )
                    )
                elif parsed.scheme not in self.ALLOWED_REMOTE_SCHEMES and not parsed.scheme.startswith("file"):
                    findings.append(
                        Finding(
                            rule_id="COMET-UNTRUSTED-ASSET-SCHEME",
                            title=f"Untrusted Asset URI Scheme ({parsed.scheme}) in Comet.ml",
                            severity=RiskLevel.MEDIUM,
                            description=f"Asset '{file_name}' uses unrecognized scheme '{parsed.scheme}'.",
                            location=f"comet:{model_name}:{file_name}",
                            category="supply_chain_integrity",
                        )
                    )

            # Check for legacy pickle in active status
            if status in ("active", "production") and file_name.lower().endswith((".pkl", ".pt", ".bin")):
                findings.append(
                    Finding(
                        rule_id="COMET-ACTIVE-LEGACY-PICKLE-MODEL",
                        title="Active Production Model in Comet.ml Uses Legacy Pickle",
                        severity=RiskLevel.HIGH,
                        description=f"Active model '{model_name}' deploys pickle format asset '{file_name}'.",
                        location=f"comet:{model_name}:{file_name}",
                        category="supply_chain_integrity",
                    )
                )

        return findings
