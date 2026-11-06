"""
DagsHub Repository and Remote Storage Security Auditor.
Validates DagsHub Git/DVC integration URLs, storage endpoints, and access tokens
to prevent data leakage, insecure transport, and unverified model uploads.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class DagshubAuditor:
    """Audits DagsHub project URLs, DVC remote endpoints, and repository configs."""

    def __init__(self, enforce_https: bool = True):
        self.enforce_https = enforce_https

    def audit_repo_url(self, repo_url: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(repo_url)

        if parsed.scheme == "http" and self.enforce_https:
            findings.append(
                Finding(
                    rule_id="DAGSHUB-INSECURE-HTTP-ENDPOINT",
                    title="Insecure HTTP Protocol for DagsHub Repository",
                    severity=RiskLevel.HIGH,
                    description=f"DagsHub repository URL uses unencrypted HTTP: {repo_url}",
                    location=repo_url,
                    category="transport_security",
                )
            )

        # Check for embedded credentials in URL
        if "@" in parsed.netloc:
            findings.append(
                Finding(
                    rule_id="DAGSHUB-EMBEDDED-CREDENTIALS-IN-URL",
                    title="Plaintext Credentials Embedded in DagsHub Remote URL",
                    severity=RiskLevel.CRITICAL,
                    description="Repository URL contains hardcoded user/token credentials.",
                    location=repo_url,
                    category="credential_exposure",
                )
            )

        return findings

    def audit_dvc_remote_config(self, remote_name: str, remote_url: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(remote_url)

        if parsed.scheme == "s3" and "s3.amazonaws.com" in parsed.netloc:
            pass  # Standard AWS S3
        elif parsed.scheme == "http":
            findings.append(
                Finding(
                    rule_id="DAGSHUB-INSECURE-DVC-STORAGE",
                    title="Insecure HTTP Endpoint for DagsHub DVC Remote Storage",
                    severity=RiskLevel.HIGH,
                    description=f"DVC remote '{remote_name}' uses insecure HTTP endpoint: {remote_url}",
                    location=f"dvc.remote:{remote_name}",
                    category="transport_security",
                )
            )

        return findings
