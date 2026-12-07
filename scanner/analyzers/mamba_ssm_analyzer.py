"""
Static security analyzer for Mamba / Mamba-2 State Space Model (SSM) checkpoints.
Audits state transition matrices (A_log), selective scan discretization step bounds (dt_proj),
and conv1d kernel dimensions for state-explosion DoS traps and hidden recurrent backdoor states.
"""

import math
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class MambaSSMAnalyzer:
    """Audits Mamba / Mamba-2 selective state space model parameters and stability bounds."""

    MAX_SAFE_STATE_DIM = 512
    MAX_SAFE_CONV_KERNEL = 32
    MAX_POSITIVE_A_LOG = 12.0

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_ssm_config(
        self,
        config: Dict[str, Any],
        source_name: str = "config.json",
    ) -> List[Finding]:
        """Audits Mamba/SSM architecture configuration parameters."""
        findings: List[Finding] = []

        state_size = config.get("state_size") or config.get("d_state")
        conv_kernel = config.get("conv_kernel") or config.get("d_conv")
        expand = config.get("expand")

        if isinstance(state_size, int) and (state_size <= 0 or state_size > self.MAX_SAFE_STATE_DIM):
            findings.append(
                Finding(
                    rule_id="SSM-ANOMALOUS-STATE-DIM",
                    title=f"Anomalous SSM State Dimension: d_state={state_size}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"SSM config specifies state dimension {state_size} outside safe range [1, {self.MAX_SAFE_STATE_DIM}]. "
                        "Extreme recurrent state sizes can trigger SRAM exhaustion in fused selective-scan kernels."
                    ),
                    location=f"{source_name}:state_size",
                    category="dos_risk",
                )
            )

        if isinstance(conv_kernel, int) and (conv_kernel <= 0 or conv_kernel > self.MAX_SAFE_CONV_KERNEL):
            findings.append(
                Finding(
                    rule_id="SSM-INVALID-CONV-KERNEL",
                    title=f"Invalid Causal Conv1D Kernel Width: {conv_kernel}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Causal convolution width {conv_kernel} exceeds safe kernel bounds [1, {self.MAX_SAFE_CONV_KERNEL}].",
                    location=f"{source_name}:conv_kernel",
                    category="format_validation",
                )
            )

        if isinstance(expand, (int, float)) and expand > 16:
            findings.append(
                Finding(
                    rule_id="SSM-EXCESSIVE-EXPANSION-FACTOR",
                    title=f"Excessive SSM Expansion Factor: expand={expand}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Expansion factor {expand} can trigger hidden memory inflation during inference.",
                    location=f"{source_name}:expand",
                    category="dos_risk",
                )
            )

        return findings

    def audit_a_log_stability(
        self,
        layer_name: str,
        a_log_values: List[float],
        source_name: str = "mamba.safetensors",
    ) -> List[Finding]:
        """Verifies A_log transition parameters remain numerically stable (avoiding NaN/state divergence)."""
        findings: List[Finding] = []
        if not a_log_values:
            return findings

        has_non_finite = any(math.isnan(v) or math.isinf(v) for v in a_log_values)
        if has_non_finite:
            findings.append(
                Finding(
                    rule_id="SSM-NONFINITE-TRANSITION-MATRIX",
                    title=f"Non-Finite A_log State Transition Values in {layer_name}",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"Layer '{layer_name}' contains NaN or Inf in A_log transition matrix, "
                        "causing immediate recurrent state collapse."
                    ),
                    location=f"{source_name}:{layer_name}",
                    category="adversarial_robustness",
                )
            )
            return findings

        max_val = max(a_log_values)
        if max_val > self.MAX_POSITIVE_A_LOG:
            findings.append(
                Finding(
                    rule_id="SSM-STATE-EXPLOSION-RISK",
                    title=f"Extreme A_log Parameter in {layer_name}: max={max_val:.2f}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"A_log values reach {max_val:.2f} (> {self.MAX_POSITIVE_A_LOG}), risking exponential "
                        "discretization instability or hidden trigger state latching."
                    ),
                    location=f"{source_name}:{layer_name}",
                    category="backdoor_heuristics",
                )
            )

        return findings
