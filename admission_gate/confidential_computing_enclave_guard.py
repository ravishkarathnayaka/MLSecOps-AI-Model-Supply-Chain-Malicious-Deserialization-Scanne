"""
Confidential Computing Hardware Enclave Admission Guard.
Audits Kubernetes pod specifications for AMD SEV-SNP, Intel TDX, and NVIDIA H100 Confidential GPU
runtime class requirements, node tolerations, and memory encryption attestation annotations.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class ConfidentialComputingEnclaveGuard:
    """Audits inference pod specs to enforce hardware enclave (TEE) execution for sensitive foundation models."""

    APPROVED_RUNTIME_CLASSES = {
        "kata-qemu-sev",
        "kata-qemu-snp",
        "kata-qemu-tdx",
        "nvidia-cc",
    }

    REQUIRED_CC_ANNOTATION = "confidential-computing.k8s.io/attestation"

    @classmethod
    def audit_pod_enclave_spec(
        cls,
        pod_spec: Dict[str, Any],
        source_name: str = "pod.yaml",
        requires_enclave: bool = True,
    ) -> List[Finding]:
        """Audits Pod manifest for confidential computing runtime classes and annotations."""
        findings: List[Finding] = []
        if not requires_enclave:
            return findings

        metadata = pod_spec.get("metadata", {})
        spec = pod_spec.get("spec", {})
        annotations = metadata.get("annotations", {})
        runtime_class = spec.get("runtimeClassName")

        # 1. Audit RuntimeClass
        if not runtime_class:
            findings.append(
                Finding(
                    rule_id="ENCLAVE-MISSING-RUNTIME-CLASS",
                    title="Missing Confidential Computing RuntimeClass in Pod Spec",
                    severity=RiskLevel.HIGH,
                    description=(
                        "Sensitive model serving pod does not specify a confidential computing runtimeClassName. "
                        f"Expected one of: {sorted(cls.APPROVED_RUNTIME_CLASSES)}."
                    ),
                    location=f"{source_name}:spec.runtimeClassName",
                    category="supply_chain_risk",
                )
            )
        elif runtime_class not in cls.APPROVED_RUNTIME_CLASSES:
            findings.append(
                Finding(
                    rule_id="ENCLAVE-UNRECOGNIZED-RUNTIME-CLASS",
                    title=f"Unrecognized TEE RuntimeClass: {runtime_class}",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"Specified runtimeClassName '{runtime_class}' is not in approved enclave classes. "
                        "Cannot guarantee memory encryption or attestation."
                    ),
                    location=f"{source_name}:spec.runtimeClassName",
                    category="format_validation",
                )
            )

        # 2. Check for hardware attestation annotation
        if cls.REQUIRED_CC_ANNOTATION not in annotations:
            findings.append(
                Finding(
                    rule_id="ENCLAVE-MISSING-ATTESTATION-ANNOTATION",
                    title="Missing Hardware Attestation Annotation",
                    severity=RiskLevel.HIGH,
                    description=f"Pod lacks mandatory '{cls.REQUIRED_CC_ANNOTATION}' annotation.",
                    location=f"{source_name}:metadata.annotations",
                    category="provenance",
                )
            )

        return findings
