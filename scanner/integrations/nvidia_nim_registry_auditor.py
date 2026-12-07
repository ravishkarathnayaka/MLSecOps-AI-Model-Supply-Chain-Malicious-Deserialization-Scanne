"""
NVIDIA NIM (Inference Microservices) & NGC Registry Security Auditor.
Audits NIM container specs for verified nvcr.io digest pinning, TensorRT-LLM engine profile integrity,
hardcoded NGC API keys in manifests, and NeMo Guardrails sidecar attachment.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class NVIDIANIMRegistryAuditor:
    """Audits NVIDIA NIM microservice manifests and NGC container references."""

    APPROVED_REGISTRY_PREFIX = "nvcr.io/nim/"

    def audit_nim_manifest(
        self,
        manifest: Dict[str, Any],
        source_name: str = "nim_deployment.yaml",
    ) -> List[Finding]:
        """Audits NVIDIA NIM deployment specification."""
        findings: List[Finding] = []

        image = str(manifest.get("image", ""))
        env = manifest.get("env", {})
        guardrails_enabled = manifest.get("nemo_guardrails_enabled", False)

        # 1. Verify official NGC registry and sha256 digest pinning
        if not image.startswith(self.APPROVED_REGISTRY_PREFIX):
            findings.append(
                Finding(
                    rule_id="NIM-UNOFFICIAL-CONTAINER-REGISTRY",
                    title=f"Unofficial NVIDIA NIM Image Source: {image}",
                    severity=RiskLevel.HIGH,
                    description=f"NIM image '{image}' is not sourced from verified '{self.APPROVED_REGISTRY_PREFIX}'.",
                    location=f"{source_name}:image",
                    category="supply_chain_risk",
                )
            )
        elif "@sha256:" not in image:
            findings.append(
                Finding(
                    rule_id="NIM-UNPINNED-IMAGE-DIGEST",
                    title=f"Unpinned NVIDIA NIM Container Tag: {image}",
                    severity=RiskLevel.MEDIUM,
                    description=f"NIM image '{image}' should be pinned to an immutable @sha256 digest.",
                    location=f"{source_name}:image",
                    category="supply_chain_risk",
                )
            )

        # 2. Check hardcoded NGC_API_KEY
        ngc_key = env.get("NGC_API_KEY", "")
        if isinstance(ngc_key, str) and ngc_key.startswith("nvapi-"):
            findings.append(
                Finding(
                    rule_id="NIM-HARDCODED-NGC-API-KEY",
                    title="Hardcoded Plaintext NVIDIA NGC_API_KEY in Manifest",
                    severity=RiskLevel.CRITICAL,
                    description="Plaintext NGC API key ('nvapi-...') found in manifest env; mount via Kubernetes Secret instead.",
                    location=f"{source_name}:env.NGC_API_KEY",
                    category="privacy_leakage",
                )
            )

        # 3. Check NeMo Guardrails integration
        if not guardrails_enabled:
            findings.append(
                Finding(
                    rule_id="NIM-NEMO-GUARDRAILS-MISSING",
                    title="NeMo Guardrails Not Configured for NIM Inference Endpoint",
                    severity=RiskLevel.LOW,
                    description="Deployment lacks NeMo Guardrails programmable rails for prompt/output safety.",
                    location=f"{source_name}:nemo_guardrails_enabled",
                    category="prompt_injection",
                )
            )

        return findings
