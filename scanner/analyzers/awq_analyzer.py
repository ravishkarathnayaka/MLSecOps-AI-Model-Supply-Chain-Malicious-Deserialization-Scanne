"""
Static security analyzer for AWQ (Activation-aware Weight Quantization) models.
Validates packed INT4/INT8 quantization tensors (qweight, qzeros, scales)
and checks for dimension consistency, packing bit anomalies, and disguised executable payloads.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AWQAnalyzer:
    """Static security validator for AWQ quantized model weights."""

    REQUIRED_SUFFIXES = ("qweight", "qzeros", "scales")
    MAX_PACKED_BITS = 32

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def analyze_tensor_metadata(
        self,
        tensor_names: List[str],
        tensor_shapes: Dict[str, List[int]],
        source_name: str = "model.awq",
    ) -> List[Finding]:
        findings: List[Finding] = []

        qweight_keys = [k for k in tensor_names if k.endswith("qweight")]
        for qw in qweight_keys:
            base_name = qw.rsplit(".qweight", 1)[0]
            # Verify companion tensors exist
            qzeros_key = f"{base_name}.qzeros"
            scales_key = f"{base_name}.scales"

            if qzeros_key not in tensor_names and self.strict_mode:
                findings.append(
                    Finding(
                        rule_id="AWQ-MISSING-QZEROS-TENSOR",
                        title="Missing Companion qzeros Tensor in AWQ Model",
                        severity=RiskLevel.MEDIUM,
                        description=f"Quantized weight '{qw}' is missing required companion '{qzeros_key}'.",
                        location=f"{source_name}:{qw}",
                        category="quantization_anomaly",
                    )
                )

            if scales_key not in tensor_names:
                findings.append(
                    Finding(
                        rule_id="AWQ-MISSING-SCALES-TENSOR",
                        title="Missing Scales Tensor in AWQ Quantized Layer",
                        severity=RiskLevel.HIGH,
                        description=f"Quantized layer '{base_name}' lacks scale factors, leading to potential corruption.",
                        location=f"{source_name}:{qw}",
                        category="quantization_anomaly",
                    )
                )

            # Check shape ratios if shapes available
            if qw in tensor_shapes and scales_key in tensor_shapes:
                qw_shape = tensor_shapes[qw]
                sc_shape = tensor_shapes[scales_key]
                if len(qw_shape) == 2 and len(sc_shape) == 2:
                    # AWQ INT4 packs 8 values into a 32-bit integer: row dimension ratio
                    if qw_shape[1] != sc_shape[1] and qw_shape[1] * 8 != sc_shape[1]:
                        findings.append(
                            Finding(
                                rule_id="AWQ-PACKED-DIMENSION-MISMATCH",
                                title="AWQ Packed Quantization Dimension Mismatch",
                                severity=RiskLevel.HIGH,
                                description=(
                                    f"Layer '{base_name}' qweight shape {qw_shape} incompatible "
                                    f"with scales shape {sc_shape}."
                                ),
                                location=f"{source_name}:{qw}",
                                category="memory_safety",
                            )
                        )

        return findings

    def analyze_bytes(self, raw_bytes: bytes, source_name: str = "model.awq") -> List[Finding]:
        findings: List[Finding] = []
        if len(raw_bytes) < 4:
            return findings

        # Check for disguised executable / shellcode headers
        if raw_bytes.startswith(b"MZ") or raw_bytes.startswith(b"\x7fELF"):
            findings.append(
                Finding(
                    rule_id="AWQ-DISGUISED-NATIVE-EXECUTABLE",
                    title="Disguised Native Executable in AWQ Artifact",
                    severity=RiskLevel.CRITICAL,
                    description="AWQ artifact starts with native binary magic header (ELF / PE).",
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings
