"""
Floating-point tensor security analyzer.
Detects IEEE 754 anomalies, denormal/subnormal numbers (DoS traps),
NaN/Inf injection, and low-order mantissa steganography in weight matrices.
"""

import math
import struct
from typing import Any, Dict, List, Tuple
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class FloatingPointAnomalyAnalyzer:
    """Detects IEEE 754 anomalies and covert mantissa steganography."""

    MAX_ALLOWABLE_NAN_RATIO = 0.001
    MAX_ALLOWABLE_INF_RATIO = 0.001
    MAX_ALLOWABLE_SUBNORMAL_RATIO = 0.01

    def __init__(self, sensitivity: float = 0.95):
        self.sensitivity = sensitivity

    def analyze_values(
        self,
        tensor_name: str,
        values: List[float],
        source_name: str = "weights",
    ) -> List[Finding]:
        """Analyzes a sequence of float values for NaN/Inf/subnormal anomalies."""
        findings: List[Finding] = []
        if not values:
            return findings

        total = len(values)
        nan_count = sum(1 for v in values if math.isnan(v))
        inf_count = sum(1 for v in values if math.isinf(v))

        # Count subnormal / denormal values (non-zero magnitude smaller than smallest normal float32: 1.17549435e-38)
        subnormal_threshold = 1.17549435e-38
        subnormal_count = sum(1 for v in values if 0.0 < abs(v) < subnormal_threshold)

        if nan_count > 0:
            ratio = nan_count / total
            if ratio > self.MAX_ALLOWABLE_NAN_RATIO:
                findings.append(
                    Finding(
                        rule_id="FP-NAN-POISONING-DETECTED",
                        title=f"NaN Value Poisoning in Tensor: {tensor_name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Tensor '{tensor_name}' contains {nan_count} ({ratio:.2%}) NaN values, "
                            "indicating potential model sabotage or DoS injection."
                        ),
                        location=f"{source_name}:{tensor_name}",
                        category="adversarial_robustness",
                    )
                )

        if inf_count > 0:
            ratio = inf_count / total
            if ratio > self.MAX_ALLOWABLE_INF_RATIO:
                findings.append(
                    Finding(
                        rule_id="FP-INF-POISONING-DETECTED",
                        title=f"Infinite Value (Inf) Anomaly in Tensor: {tensor_name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Tensor '{tensor_name}' contains {inf_count} ({ratio:.2%}) Infinite values, "
                            "capable of causing gradient explosion or inference crashes."
                        ),
                        location=f"{source_name}:{tensor_name}",
                        category="adversarial_robustness",
                    )
                )

        if subnormal_count > 0:
            ratio = subnormal_count / total
            if ratio > self.MAX_ALLOWABLE_SUBNORMAL_RATIO:
                findings.append(
                    Finding(
                        rule_id="FP-SUBNORMAL-DOS-TRAP",
                        title=f"Subnormal (Denormal) DoS Trap in Tensor: {tensor_name}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Tensor '{tensor_name}' contains {subnormal_count} ({ratio:.2%}) subnormal numbers. "
                            "Subnormals trigger slow software microcode traps on CUDA/x86 pipelines."
                        ),
                        location=f"{source_name}:{tensor_name}",
                        category="dos_risk",
                    )
                )

        return findings

    def analyze_mantissa_entropy(
        self,
        tensor_name: str,
        raw_float_bytes: bytes,
        source_name: str = "weights",
    ) -> List[Finding]:
        """Inspects lowest 8 bits of float32 mantissas for high entropy (covert data exfiltration)."""
        findings: List[Finding] = []
        if len(raw_float_bytes) < 4:
            return findings

        # Extract lowest byte of each 4-byte float
        lsb_bytes = bytearray()
        for i in range(0, len(raw_float_bytes) - 3, 4):
            # In little-endian IEEE 754, byte 0 contains the lowest 8 bits of the mantissa
            lsb_bytes.append(raw_float_bytes[i])

        if len(lsb_bytes) >= 64:
            # Calculate Shannon entropy on LSBs
            counts = [0] * 256
            for b in lsb_bytes:
                counts[b] += 1
            entropy = 0.0
            total_b = len(lsb_bytes)
            for c in counts:
                if c > 0:
                    p = c / total_b
                    entropy -= p * math.log2(p)

            # Natural weights have biased LSB distributions (entropy ~ 5.5 - 7.0).
            # Pure encrypted/compressed payloads hidden in LSBs exhibit entropy > 7.95
            if entropy > 7.95:
                findings.append(
                    Finding(
                        rule_id="FP-MANTISSA-STEGANOGRAPHY-PAYLOAD",
                        title=f"High-Entropy LSB Mantissa Anomaly in Tensor: {tensor_name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Tensor '{tensor_name}' least-significant mantissa bytes exhibit "
                            f"abnormally high entropy ({entropy:.3f}/8.0), suggesting covert steganographic data."
                        ),
                        location=f"{source_name}:{tensor_name}",
                        category="steganography",
                    )
                )

        return findings
