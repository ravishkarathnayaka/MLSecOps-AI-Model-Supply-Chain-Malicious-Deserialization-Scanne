"""
NVIDIA Multi-Instance GPU (MIG) & Hardware Isolation Admission Guard.
Validates Kubernetes Pod specs requesting GPU resources in multi-tenant inference clusters,
enforcing MIG slice allocation (`nvidia.com/mig-*`) instead of shared time-sliced GPUs,
and blocking privileged GPU device mounts (`hostIPC`, `privileged: true`).
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class GPUMIGIsolationGuard:
    """Enforces NVIDIA MIG hardware isolation and blocks unsafe GPU privilege escalation."""

    @classmethod
    def audit_gpu_pod_spec(
        cls,
        pod_spec: Dict[str, Any],
        multi_tenant_cluster: bool = True,
        source_name: str = "inference_pod.yaml",
    ) -> List[Finding]:
        """Audits Kubernetes Pod manifest requesting GPU resources."""
        findings: List[Finding] = []
        spec = pod_spec.get("spec", {})
        containers = spec.get("containers", [])

        # 1. Block hostIPC sharing (enables CUDA IPC memory snooping between pods)
        if spec.get("hostIPC", False):
            findings.append(
                Finding(
                    rule_id="GPU-HOST-IPC-MEMORY-EXPOSURE",
                    title="Pod Enables hostIPC Enabling Cross-Pod CUDA IPC Snooping",
                    severity=RiskLevel.CRITICAL,
                    description="Sharing hostIPC namespace allows co-resident GPU containers to inspect peer shared memory.",
                    location=f"{source_name}:spec.hostIPC",
                    category="side_channel_attack",
                )
            )

        for c in containers:
            c_name = c.get("name", "unnamed")
            sec_ctx = c.get("securityContext", {})
            limits = c.get("resources", {}).get("limits", {})

            if sec_ctx.get("privileged", False):
                findings.append(
                    Finding(
                        rule_id="GPU-PRIVILEGED-CONTAINER-EXECUTION",
                        title=f"Privileged GPU Inference Container: {c_name}",
                        severity=RiskLevel.CRITICAL,
                        description=f"Container '{c_name}' runs in privileged mode, granting full host GPU driver & kernel access.",
                        location=f"{source_name}:{c_name}",
                        category="arbitrary_code_execution",
                    )
                )

            # In multi-tenant clusters, flag whole/time-sliced nvidia.com/gpu when MIG is preferred
            has_shared_gpu = "nvidia.com/gpu" in limits
            has_mig_slice = any(k.startswith("nvidia.com/mig-") for k in limits.keys())
            if multi_tenant_cluster and has_shared_gpu and not has_mig_slice:
                findings.append(
                    Finding(
                        rule_id="GPU-MISSING-MIG-HARDWARE-ISOLATION",
                        title=f"Container '{c_name}' Uses Unpartitioned/Time-Sliced GPU in Multi-Tenant Cluster",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Container '{c_name}' requests 'nvidia.com/gpu' without hardware MIG partitioning "
                            "(e.g., nvidia.com/mig-1g.10gb), increasing cross-tenant cache side-channel exposure."
                        ),
                        location=f"{source_name}:{c_name}.resources.limits",
                        category="side_channel_attack",
                    )
                )

        return findings
