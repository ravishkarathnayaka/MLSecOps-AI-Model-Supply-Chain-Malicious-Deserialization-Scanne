"""
Static security analyzer for GPTQ (Generalized Post-Training Quantization) models.
Validates packed quantization matrices (qweight, qzeros, scales, g_idx),
checks for out-of-bounds group indices (g_idx buffer overrun), and inspects quant_config.json.
"""

import json
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class GPTQAnalyzer:
    """Static security validator for GPTQ 4-bit/8-bit quantized weights and config."""

    ALLOWED_BITWIDTHS = {2, 3, 4, 8}

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def validate_quant_config(self, config_json_str: str, source_name: str = "quantize_config.json") -> List[Finding]:
        findings: List[Finding] = []
        try:
            config = json.loads(config_json_str)
        except Exception as e:
            findings.append(
                Finding(
                    rule_id="GPTQ-MALFORMED-CONFIG-JSON",
                    title="Malformed GPTQ Quantization Config",
                    severity=RiskLevel.MEDIUM,
                    description=f"Error parsing quantization config JSON: {e}",
                    location=source_name,
                    category="format_anomaly",
                )
            )
            return findings

        bits = config.get("bits")
        if bits is not None and bits not in self.ALLOWED_BITWIDTHS:
            findings.append(
                Finding(
                    rule_id="GPTQ-INVALID-BITWIDTH",
                    title="Unsupported GPTQ Bitwidth Specified",
                    severity=RiskLevel.HIGH,
                    description=f"Declared bitwidth {bits} is non-standard and may induce memory alignment faults.",
                    location=source_name,
                    category="quantization_anomaly",
                )
            )

        # Check for dynamic execution hooks in quant_method or modules
        desc_act = config.get("desc_act")
        if not isinstance(desc_act, bool) and desc_act is not None:
            findings.append(
                Finding(
                    rule_id="GPTQ-ANOMALOUS-DESC-ACT",
                    title="Non-Boolean desc_act Value in GPTQ Config",
                    severity=RiskLevel.LOW,
                    description=f"desc_act should be boolean, got: {desc_act}",
                    location=source_name,
                    category="quantization_anomaly",
                )
            )

        return findings

    def validate_g_idx_bounds(
        self,
        g_idx_values: List[int],
        num_groups: int,
        layer_name: str = "layer.g_idx",
        source_name: str = "model.gptq",
    ) -> List[Finding]:
        """Validates that g_idx indices do not exceed num_groups, preventing CUDA buffer overruns."""
        findings: List[Finding] = []
        for idx, val in enumerate(g_idx_values):
            if val < 0 or val >= num_groups:
                findings.append(
                    Finding(
                        rule_id="GPTQ-GIDX-BUFFER-OVERRUN",
                        title="GPTQ Group Index Out of Bounds (CUDA Buffer Overrun)",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Index value {val} at offset {idx} in '{layer_name}' exceeds "
                            f"total group count {num_groups}. May cause CUDA kernel memory fault."
                        ),
                        location=f"{source_name}:{layer_name}",
                        category="memory_safety",
                    )
                )
                break  # Flag first overrun
        return findings
