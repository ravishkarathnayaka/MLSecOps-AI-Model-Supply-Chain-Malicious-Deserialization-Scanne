"""
Static security analyzer for HQQ (Half-Quadratic Quantization) models.
Validates HQQ metadata, scale/zero-point tensor consistency, and bitwidth bounds.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class HQQAnalyzer:
    """Static security validator for HQQ quantized state dicts and metadata."""

    VALID_NBITS = {1, 2, 3, 4, 8}

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def validate_meta(
        self,
        meta_dict: Dict[str, Any],
        layer_name: str = "layer.meta",
        source_name: str = "model.hqq",
    ) -> List[Finding]:
        findings: List[Finding] = []

        nbits = meta_dict.get("nbits")
        if nbits is not None and nbits not in self.VALID_NBITS:
            findings.append(
                Finding(
                    rule_id="HQQ-INVALID-NBITS",
                    title="Unsupported Bitwidth in HQQ Quantization Meta",
                    severity=RiskLevel.HIGH,
                    description=f"HQQ layer '{layer_name}' specifies unsupported nbits={nbits}. Must be in {self.VALID_NBITS}.",
                    location=f"{source_name}:{layer_name}",
                    category="quantization_anomaly",
                )
            )

        group_size = meta_dict.get("group_size")
        if group_size is not None and group_size <= 0:
            findings.append(
                Finding(
                    rule_id="HQQ-INVALID-GROUP-SIZE",
                    title="Invalid Non-Positive Group Size in HQQ Meta",
                    severity=RiskLevel.HIGH,
                    description=f"group_size {group_size} is non-positive; leads to division by zero.",
                    location=f"{source_name}:{layer_name}",
                    category="quantization_anomaly",
                )
            )

        # Check scale and zero presence
        has_scale = meta_dict.get("scale") is not None
        has_zero = meta_dict.get("zero") is not None

        if not has_scale:
            findings.append(
                Finding(
                    rule_id="HQQ-MISSING-SCALE-METADATA",
                    title="Missing Scale Parameter in HQQ Metadata",
                    severity=RiskLevel.HIGH,
                    description=f"Layer '{layer_name}' metadata is missing required scale parameter.",
                    location=f"{source_name}:{layer_name}",
                    category="quantization_anomaly",
                )
            )

        if not has_zero and self.strict_mode:
            findings.append(
                Finding(
                    rule_id="HQQ-MISSING-ZERO-POINT",
                    title="Missing Zero-Point Parameter in HQQ Metadata",
                    severity=RiskLevel.MEDIUM,
                    description=f"Layer '{layer_name}' metadata is missing zero parameter.",
                    location=f"{source_name}:{layer_name}",
                    category="quantization_anomaly",
                )
            )

        return findings
