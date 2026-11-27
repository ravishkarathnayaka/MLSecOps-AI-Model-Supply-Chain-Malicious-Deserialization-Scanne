"""
Kubernetes Event-driven Autoscaling (KEDA) ScaledObject Guard for AI Inference Workloads.
Audits ScaledObject specs for inference endpoints (vLLM, Triton), validates cooldown periods,
detects autoscaling thrashing parameters, and enforces maximum replica caps against resource starvation.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class KEDAScalerGuard:
    """Audits KEDA ScaledObject and TriggerAuthentication specifications."""

    MAX_SAFE_REPLICA_COUNT = 64
    MIN_SAFE_COOLDOWN_PERIOD_SEC = 30

    @classmethod
    def audit_scaled_object(
        cls,
        scaled_object: Dict[str, Any],
        source_name: str = "keda_scaledobject.yaml",
    ) -> List[Finding]:
        """Audits KEDA ScaledObject manifest."""
        findings: List[Finding] = []

        spec = scaled_object.get("spec", {})
        min_replicas = spec.get("minReplicaCount", 0)
        max_replicas = spec.get("maxReplicaCount", 1)
        cooldown = spec.get("cooldownPeriod", 300)
        triggers = spec.get("triggers", [])

        # 1. Max replica count safety check
        if max_replicas > cls.MAX_SAFE_REPLICA_COUNT:
            findings.append(
                Finding(
                    rule_id="KEDA-EXCESSIVE-MAX-REPLICA-COUNT",
                    title=f"Excessive Max Replica Count in ScaledObject: {max_replicas}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"KEDA maxReplicaCount ({max_replicas}) exceeds cluster safety threshold of {cls.MAX_SAFE_REPLICA_COUNT}. "
                        "May cause sudden GPU cluster quota starvation during traffic surges or DDoS."
                    ),
                    location=f"{source_name}:maxReplicaCount",
                    category="dos_risk",
                )
            )

        # 2. Cooldown period check (prevent flapping / thrashing)
        if cooldown < cls.MIN_SAFE_COOLDOWN_PERIOD_SEC:
            findings.append(
                Finding(
                    rule_id="KEDA-AUTOSCALER-THRASHING-RISK",
                    title=f"Short Cooldown Period Risking Autoscaler Flapping: {cooldown}s",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"Cooldown period of {cooldown}s is too short (< {cls.MIN_SAFE_COOLDOWN_PERIOD_SEC}s). "
                        "Causes rapid pod creation/destruction cycles, stressing cluster etcd and GPU node drivers."
                    ),
                    location=f"{source_name}:cooldownPeriod",
                    category="dos_risk",
                )
            )

        # 3. Check trigger types
        for idx, trigger in enumerate(triggers):
            t_type = trigger.get("type", "unknown")
            if t_type == "external" and not trigger.get("authenticationRef"):
                findings.append(
                    Finding(
                        rule_id="KEDA-UNAUTHENTICATED-EXTERNAL-METRIC-TRIGGER",
                        title=f"Unauthenticated External Scaler Trigger in ScaledObject: trigger[{idx}]",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Trigger {idx} uses external scaler '{t_type}' without TriggerAuthentication ref. "
                            "Allows untrusted network actors to manipulate autoscaling thresholds."
                        ),
                        location=f"{source_name}:triggers[{idx}]",
                        category="supply_chain_risk",
                    )
                )

        return findings
