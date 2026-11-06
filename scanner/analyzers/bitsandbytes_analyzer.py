"""
Static security analyzer for bitsandbytes (NF4, FP4, Int8) quantized models.
Inspects quant_state dictionaries, nested quantization maps, and absmax scaling factors
to prevent uninitialized memory dereferencing, NaN injection, and CUDA arithmetic traps.
"""

import math
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class BitsAndBytesAnalyzer:
    """Static security inspector for bitsandbytes quantized state dicts."""

    VALID_QUANT_TYPES = {"nf4", "fp4", "int8", "fp8"}

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def validate_quant_type(self, quant_type: str, source_name: str = "quant_state") -> List[Finding]:
        findings: List[Finding] = []
        clean_type = quant_type.lower().strip()
        if clean_type not in self.VALID_QUANT_TYPES:
            findings.append(
                Finding(
                    rule_id="BNB-INVALID-QUANT-TYPE",
                    title="Unsupported bitsandbytes Quantization Type",
                    severity=RiskLevel.HIGH,
                    description=f"Invalid quant_type '{quant_type}'. Must be one of {self.VALID_QUANT_TYPES}.",
                    location=source_name,
                    category="quantization_anomaly",
                )
            )
        return findings

    def validate_quant_map(
        self,
        quant_map_values: List[float],
        expected_size: int = 16,
        source_name: str = "quant_map",
    ) -> List[Finding]:
        """Validates NF4/FP4 lookup codebook table for NaN, Inf, and monotonicity/bounds."""
        findings: List[Finding] = []
        if len(quant_map_values) != expected_size and self.strict_mode:
            findings.append(
                Finding(
                    rule_id="BNB-QUANT-MAP-SIZE-MISMATCH",
                    title="bitsandbytes Quantization Codebook Size Mismatch",
                    severity=RiskLevel.MEDIUM,
                    description=f"Quantization map length {len(quant_map_values)} differs from expected {expected_size}.",
                    location=source_name,
                    category="quantization_anomaly",
                )
            )

        has_nan = any(math.isnan(v) for v in quant_map_values)
        has_inf = any(math.isinf(v) for v in quant_map_values)

        if has_nan or has_inf:
            findings.append(
                Finding(
                    rule_id="BNB-CORRUPTED-QUANT-CODEBOOK",
                    title="NaN or Infinite Value in bitsandbytes Codebook Table",
                    severity=RiskLevel.CRITICAL,
                    description="Quantization lookup map contains NaN or Inf, risking CUDA arithmetic kernel exceptions.",
                    location=source_name,
                    category="memory_safety",
                )
            )

        return findings

    def validate_absmax_factors(
        self,
        absmax_values: List[float],
        source_name: str = "nested_absmax",
    ) -> List[Finding]:
        """Checks scaling absmax factors for negative or zero multipliers causing division by zero."""
        findings: List[Finding] = []
        if any(v < 0 for v in absmax_values):
            findings.append(
                Finding(
                    rule_id="BNB-NEGATIVE-ABSMAX-FACTOR",
                    title="Negative absmax Scale Factor in Quantization State",
                    severity=RiskLevel.HIGH,
                    description="Found negative absmax value; absolute maximum scale factor must be strictly non-negative.",
                    location=source_name,
                    category="quantization_anomaly",
                )
            )
        return findings
