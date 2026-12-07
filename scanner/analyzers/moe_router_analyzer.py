"""
Static security analyzer for Mixture-of-Experts (MoE) architectures (Mixtral, DeepSeek-MoE, Qwen-MoE).
Audits router gating configurations, detects routing collapse / Trojan sleeper experts,
and checks top-k expert capacity bounds against compute exhaustion DoS.
"""

import math
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class MoERouterAnalyzer:
    """Audits Mixture-of-Experts gating networks and expert weight anomalies."""

    MAX_SAFE_EXPERTS = 512
    SLEEPER_EXPERT_NORM_RATIO = 4.0

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_moe_config(
        self,
        config: Dict[str, Any],
        source_name: str = "config.json",
    ) -> List[Finding]:
        """Audits MoE architectural parameters (num_local_experts, num_experts_per_tok)."""
        findings: List[Finding] = []

        num_experts = config.get("num_local_experts") or config.get("n_routed_experts")
        top_k = config.get("num_experts_per_tok")

        if isinstance(num_experts, int):
            if num_experts <= 0 or num_experts > self.MAX_SAFE_EXPERTS:
                findings.append(
                    Finding(
                        rule_id="MOE-ANOMALOUS-EXPERT-COUNT",
                        title=f"Anomalous Routed Expert Count: {num_experts}",
                        severity=RiskLevel.HIGH,
                        description=f"MoE declares {num_experts} experts outside safe range [1, {self.MAX_SAFE_EXPERTS}].",
                        location=f"{source_name}:num_local_experts",
                        category="dos_risk",
                    )
                )

        if isinstance(num_experts, int) and isinstance(top_k, int):
            if top_k <= 0 or top_k > num_experts:
                findings.append(
                    Finding(
                        rule_id="MOE-INVALID-TOPK-ROUTING",
                        title=f"Invalid MoE Top-K Routing: top_k={top_k}, num_experts={num_experts}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Top-K routing ({top_k}) exceeds total available experts ({num_experts}). "
                            "Triggers out-of-bounds expert index dereference during dispatch."
                        ),
                        location=f"{source_name}:num_experts_per_tok",
                        category="memory_safety",
                    )
                )

        return findings

    def detect_sleeper_expert_outliers(
        self,
        expert_norms: Dict[str, float],
        source_name: str = "moe_weights.safetensors",
    ) -> List[Finding]:
        """Flags individual experts whose L2 weight norm dramatically diverges from peer experts (sleeper Trojan)."""
        findings: List[Finding] = []
        if len(expert_norms) < 2:
            return findings

        values = list(expert_norms.values())
        median_norm = sorted(values)[len(values) // 2]
        if median_norm <= 0:
            return findings

        for expert_id, norm in expert_norms.items():
            ratio = norm / median_norm
            if ratio > self.SLEEPER_EXPERT_NORM_RATIO:
                findings.append(
                    Finding(
                        rule_id="MOE-SLEEPER-EXPERT-NORM-OUTLIER",
                        title=f"Anomalous Outlier Expert Detected: {expert_id} ({ratio:.2f}x median)",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Expert '{expert_id}' exhibits weight norm {norm:.2f} ({ratio:.2f}x median {median_norm:.2f}). "
                            "Severe inter-expert norm divergence is a primary indicator of dormant Trojan experts."
                        ),
                        location=f"{source_name}:{expert_id}",
                        category="backdoor_heuristics",
                    )
                )

        return findings
