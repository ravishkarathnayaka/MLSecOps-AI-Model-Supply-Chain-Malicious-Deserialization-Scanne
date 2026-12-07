"""
Static security analyzer for FP8 (E4M3FN / E5M2) and MXFP8 quantized model checkpoints.
Validates per-tensor and block-wise scaling factors, detects scale zeroing or overflow traps,
and guards against unsupported quantization schemes hiding unvetted payloads.
"""

import math
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class FP8E4M3Analyzer:
    """Audits FP8 (E4M3 / E5M2) quantization metadata and scaling tensors."""

    SUPPORTED_FP8_FORMATS = {"e4m3", "e4m3fn", "e5m2", "mxfp8"}
    MAX_SAFE_SCALE = 1e6
    MIN_SAFE_SCALE = 1e-6

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_quantization_config(
        self,
        quant_config: Dict[str, Any],
        source_name: str = "config.json",
    ) -> List[Finding]:
        """Audits FP8 quantization_config metadata."""
        findings: List[Finding] = []

        fmt = str(quant_config.get("fmt", quant_config.get("fp8_format", "e4m3fn"))).lower()
        block_size = quant_config.get("weight_block_size")

        if fmt not in self.SUPPORTED_FP8_FORMATS:
            findings.append(
                Finding(
                    rule_id="FP8-UNRECOGNIZED-FORMAT",
                    title=f"Unrecognized FP8 Numeric Format: {fmt}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Format '{fmt}' is not a standard IEEE/OCP FP8 format ({sorted(self.SUPPORTED_FP8_FORMATS)}).",
                    location=f"{source_name}:quantization_config",
                    category="format_validation",
                )
            )

        if isinstance(block_size, list):
            if any(not isinstance(b, int) or b <= 0 or b > 1024 for b in block_size):
                findings.append(
                    Finding(
                        rule_id="FP8-INVALID-BLOCK-SIZE",
                        title=f"Invalid FP8 Microscaling Block Size: {block_size}",
                        severity=RiskLevel.HIGH,
                        description=f"Block size {block_size} contains invalid dimensions risking kernel memory misalignment.",
                        location=f"{source_name}:weight_block_size",
                        category="memory_safety",
                    )
                )

        return findings

    def audit_scale_factors(
        self,
        tensor_name: str,
        scales: List[float],
        source_name: str = "model.safetensors",
    ) -> List[Finding]:
        """Verifies FP8 dequantization scale tensors contain valid finite non-zero bounds."""
        findings: List[Finding] = []
        if not scales:
            return findings

        if any(math.isnan(s) or math.isinf(s) for s in scales):
            findings.append(
                Finding(
                    rule_id="FP8-NONFINITE-SCALE-FACTOR",
                    title=f"NaN/Inf FP8 Dequantization Scale in {tensor_name}",
                    severity=RiskLevel.CRITICAL,
                    description=f"Scale tensor '{tensor_name}' contains NaN or Inf values, poisoning full layer dequantization.",
                    location=f"{source_name}:{tensor_name}",
                    category="adversarial_robustness",
                )
            )
            return findings

        if any(s <= 0.0 or s > self.MAX_SAFE_SCALE for s in scales):
            findings.append(
                Finding(
                    rule_id="FP8-OUT-OF-RANGE-SCALE-FACTOR",
                    title=f"Out-of-Range FP8 Scale Factor in {tensor_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Scale tensor '{tensor_name}' has non-positive or overflow scale factors (> {self.MAX_SAFE_SCALE}). "
                        "Can induce division-by-zero or activation overflow."
                    ),
                    location=f"{source_name}:{tensor_name}",
                    category="adversarial_robustness",
                )
            )

        return findings
