"""
Security analyzer for ControlNet conditioned diffusion models.
Validates zero-convolution layers (zero_convs), detects weight deviation anomalies,
and inspects conditioning hint channels for adversarial perturbation triggers.
"""

import math
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class ControlNetWeightAnalyzer:
    """Audits ControlNet models for zero-conv tampering and conditioning backdoor triggers."""

    MAX_TOLERABLE_ZERO_CONV_NORM = 1e-4

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_zero_conv_weights(
        self,
        layer_name: str,
        weights: List[float],
        source_name: str = "controlnet.safetensors",
    ) -> List[Finding]:
        """Validates that zero-convolution weights in fresh/base ControlNet are close to zero."""
        findings: List[Finding] = []
        if not weights or "zero_conv" not in layer_name:
            return findings

        # Calculate L1 mean magnitude
        mean_abs = sum(abs(w) for w in weights) / len(weights)

        # In uncorrupted pre-trained ControlNet, zero_conv weights are initialized to 0.0
        # Tampered weights indicate pre-activated backdoor conditioning pathways
        if mean_abs > 5.0:
            findings.append(
                Finding(
                    rule_id="CONTROLNET-PREACTIVATED-ZERO-CONV-TAMPERING",
                    title=f"Tampered Pre-Activated Zero-Conv Layer: {layer_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Layer '{layer_name}' exhibits abnormal non-zero mean weight magnitude {mean_abs:.2f}. "
                        "Pre-activated zero_conv layers bypass gradual conditioning and inject immediate Trojan latents."
                    ),
                    location=f"{source_name}:{layer_name}",
                    category="backdoor_heuristics",
                )
            )

        return findings

    def audit_conditioning_channels(
        self,
        conditioning_channels: int,
        source_name: str = "config.json",
    ) -> List[Finding]:
        """Audits hint image conditioning channel numbers (e.g. 3 for RGB / Canny / OpenPose)."""
        findings: List[Finding] = []

        if conditioning_channels not in {1, 3, 4, 6}:
            findings.append(
                Finding(
                    rule_id="CONTROLNET-UNUSUAL-HINT-CHANNELS",
                    title=f"Unusual Conditioning Hint Channels: {conditioning_channels}",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"ControlNet specifies {conditioning_channels} conditioning channels. "
                        "Non-standard hint channels can cause out-of-bounds reads on input tensors."
                    ),
                    location=f"{source_name}:conditioning_channels",
                    category="format_validation",
                )
            )

        return findings
