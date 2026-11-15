"""
Static security analyzer for TensorFlow Lite (.tflite) FlatBuffer model archives.
Inspects FlatBuffer header structure, verifies operator codes, flags custom/Flex ops,
and guards against tensor buffer integer overflows and negative dimension tampering.
"""

import struct
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TFLiteFlatBufferAnalyzer:
    """Security analyzer for TensorFlow Lite FlatBuffer binary models."""

    TFLITE_FILE_IDENTIFIER = b"TFL3"
    MAX_SAFE_TENSOR_DIMS = 8
    MAX_BUFFER_SIZE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB limit per tensor buffer

    # Known risky or unverified custom operator codes
    DANGEROUS_CUSTOM_OPS = {
        "FlexDelegate",
        "FlexOp",
        "PyExecute",
        "CustomEvalOp",
        "ShellExecutionOp",
        "SystemCommandOp",
    }

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def analyze_bytes(self, raw_bytes: bytes, source_name: str = "model.tflite") -> List[Finding]:
        """Inspects raw byte buffer of a .tflite FlatBuffer file."""
        findings: List[Finding] = []

        if len(raw_bytes) < 8:
            findings.append(
                Finding(
                    rule_id="TFLITE-TRUNCATED-HEADER",
                    title="Truncated TFLite FlatBuffer Header",
                    severity=RiskLevel.HIGH,
                    description=f"File '{source_name}' has insufficient size ({len(raw_bytes)} bytes) for TFLite FlatBuffer.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # Check file identifier at offset 4..8
        file_identifier = raw_bytes[4:8]
        if file_identifier != self.TFLITE_FILE_IDENTIFIER:
            findings.append(
                Finding(
                    rule_id="TFLITE-INVALID-MAGIC-IDENTIFIER",
                    title="Invalid TFLite Magic File Identifier",
                    severity=RiskLevel.MEDIUM,
                    description=f"Expected 'TFL3' FlatBuffer identifier at offset 4, found {file_identifier!r}.",
                    location=source_name,
                    category="format_validation",
                )
            )

        # Check for disguised native executables (ELF / PE)
        if raw_bytes.startswith(b"MZ") or raw_bytes.startswith(b"\x7fELF"):
            findings.append(
                Finding(
                    rule_id="TFLITE-DISGUISED-NATIVE-BINARY",
                    title="Disguised Native Binary inside TFLite Artifact",
                    severity=RiskLevel.CRITICAL,
                    description="File starts with executable magic header (PE/ELF), indicating disguised payload.",
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings

    def analyze_model_metadata(
        self,
        operator_codes: List[str],
        tensors: List[Dict[str, Any]],
        source_name: str = "model.tflite",
    ) -> List[Finding]:
        """Validates operator codes and tensor dimension safety."""
        findings: List[Finding] = []

        # 1. Audit operator codes
        for op in operator_codes:
            if op in self.DANGEROUS_CUSTOM_OPS:
                findings.append(
                    Finding(
                        rule_id="TFLITE-DANGEROUS-CUSTOM-OPERATOR",
                        title=f"Dangerous Custom Operator in TFLite Model: {op}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Model uses unverified/arbitrary custom operator '{op}' "
                            "capable of delegating execution outside sandboxed TFLite runtime."
                        ),
                        location=f"{source_name}:{op}",
                        category="arbitrary_code_execution",
                    )
                )
            elif op.startswith("Flex") and self.strict_mode:
                findings.append(
                    Finding(
                        rule_id="TFLITE-FLEX-DELEGATE-DETECTED",
                        title="TensorFlow Flex Delegate Operator Detected",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Operator '{op}' relies on Select TF ops (Flex delegate), "
                            "pulling in extensive native TensorFlow C++ kernels."
                        ),
                        location=f"{source_name}:{op}",
                        category="supply_chain_risk",
                    )
                )

        # 2. Audit tensor metadata for negative dimensions or buffer overflow sizes
        for tensor in tensors:
            t_name = tensor.get("name", "unnamed_tensor")
            shape = tensor.get("shape", [])
            buffer_size = tensor.get("buffer_size", 0)

            # Check negative dimensions
            if any(dim < 0 for dim in shape):
                findings.append(
                    Finding(
                        rule_id="TFLITE-NEGATIVE-TENSOR-DIMENSION",
                        title="Negative Tensor Dimension in TFLite Metadata",
                        severity=RiskLevel.HIGH,
                        description=f"Tensor '{t_name}' specifies negative shape {shape}, which can cause heap overflow.",
                        location=f"{source_name}:{t_name}",
                        category="memory_safety",
                    )
                )

            # Check abnormal rank
            if len(shape) > self.MAX_SAFE_TENSOR_DIMS:
                findings.append(
                    Finding(
                        rule_id="TFLITE-EXCESSIVE-TENSOR-RANK",
                        title="Excessive Tensor Rank in TFLite Metadata",
                        severity=RiskLevel.LOW,
                        description=f"Tensor '{t_name}' has rank {len(shape)} exceeding safe limit of {self.MAX_SAFE_TENSOR_DIMS}.",
                        location=f"{source_name}:{t_name}",
                        category="dos_risk",
                    )
                )

            # Check buffer size limits
            if buffer_size > self.MAX_BUFFER_SIZE_BYTES:
                findings.append(
                    Finding(
                        rule_id="TFLITE-EXCESSIVE-BUFFER-ALLOCATION",
                        title="Excessive Buffer Allocation in TFLite Tensor",
                        severity=RiskLevel.MEDIUM,
                        description=f"Tensor '{t_name}' requests buffer of {buffer_size} bytes exceeding 2 GB safety threshold.",
                        location=f"{source_name}:{t_name}",
                        category="dos_risk",
                    )
                )

        return findings
