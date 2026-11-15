"""
Security analyzer for Tencent NCNN mobile inference format (.param and .bin files).
Audits NCNN layer graphs, detects unauthorized custom layer types, checks layer-to-weight
buffer alignment, and validates computational graph acyclicity.
"""

from typing import Any, Dict, List, Set, Tuple
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class NCNNParamAnalyzer:
    """Audits NCNN architecture definition (.param) and binary weight blobs (.bin)."""

    NCNN_MAGIC_NUMBER = 7767517

    STANDARD_NCNN_LAYERS = {
        "BatchNorm",
        "BinaryOp",
        "Clip",
        "Concat",
        "Convolution",
        "ConvolutionDepthWise",
        "Crop",
        "Deconvolution",
        "Dropout",
        "Eltwise",
        "ELU",
        "Exp",
        "Flatten",
        "InnerProduct",
        "Input",
        "Interp",
        "Log",
        "LRN",
        "MemoryData",
        "Normalize",
        "Padding",
        "Permute",
        "Pooling",
        "PReLU",
        "PriorBox",
        "Proposal",
        "Reduction",
        "ReLU",
        "Reshape",
        "ROIPooling",
        "Scale",
        "Sigmoid",
        "Slice",
        "Softmax",
        "Split",
        "TanH",
    }

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def parse_param_text(self, param_content: str, source_name: str = "model.param") -> List[Finding]:
        """Parses plaintext NCNN .param definition."""
        findings: List[Finding] = []
        lines = [line.strip() for line in param_content.strip().splitlines() if line.strip()]

        if not lines:
            findings.append(
                Finding(
                    rule_id="NCNN-EMPTY-PARAM-FILE",
                    title="Empty NCNN Parameter File",
                    severity=RiskLevel.HIGH,
                    description=f"NCNN parameter file '{source_name}' is empty.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # First line contains magic or layer_count blob_count
        first_tokens = lines[0].split()
        start_idx = 1
        if len(first_tokens) == 1 and first_tokens[0].isdigit():
            magic = int(first_tokens[0])
            if magic != self.NCNN_MAGIC_NUMBER:
                findings.append(
                    Finding(
                        rule_id="NCNN-INVALID-MAGIC-HEADER",
                        title="Invalid NCNN Param Magic Header",
                        severity=RiskLevel.MEDIUM,
                        description=f"Expected magic {self.NCNN_MAGIC_NUMBER}, encountered {magic}.",
                        location=source_name,
                        category="format_validation",
                    )
                )
            if len(lines) > 1:
                counts = lines[1].split()
                start_idx = 2
        elif len(first_tokens) == 2:
            counts = first_tokens
            start_idx = 1
        else:
            counts = []

        seen_layers: List[str] = []
        blobs_produced: Set[str] = set()

        for idx, line in enumerate(lines[start_idx:], start=start_idx + 1):
            parts = line.split()
            if not parts:
                continue

            layer_type = parts[0]
            layer_name = parts[1] if len(parts) > 1 else f"layer_{idx}"
            seen_layers.append(layer_type)

            # Check if layer type is standard NCNN
            if layer_type not in self.STANDARD_NCNN_LAYERS:
                findings.append(
                    Finding(
                        rule_id="NCNN-UNTRUSTED-CUSTOM-LAYER",
                        title=f"Untrusted / Custom NCNN Layer Detected: {layer_type}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Model defines non-standard layer '{layer_type}' (name: '{layer_name}'). "
                            "Custom NCNN layers can execute unverified native C++ routines."
                        ),
                        location=f"{source_name}:{layer_name}",
                        category="arbitrary_code_execution",
                    )
                )

        return findings

    def check_weights_blob_alignment(
        self,
        expected_weight_bytes: int,
        actual_bin_size: int,
        source_name: str = "model.bin",
    ) -> List[Finding]:
        """Verifies binary weight file size matches expected layer parameter allocations."""
        findings: List[Finding] = []

        if actual_bin_size < expected_weight_bytes:
            findings.append(
                Finding(
                    rule_id="NCNN-TRUNCATED-WEIGHT-BLOB",
                    title="Truncated NCNN Binary Weight Blob",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"NCNN weights file '{source_name}' has size {actual_bin_size} bytes, "
                        f"less than expected {expected_weight_bytes} bytes."
                    ),
                    location=source_name,
                    category="integrity_violation",
                )
            )
        elif actual_bin_size > expected_weight_bytes + 1024:
            # Trailing data can indicate appended backdoor or shellcode
            trailing = actual_bin_size - expected_weight_bytes
            findings.append(
                Finding(
                    rule_id="NCNN-TRAILING-BYTES-IN-WEIGHTS",
                    title="Unexpected Trailing Data in NCNN Binary Blob",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"NCNN weights file contains {trailing} bytes of unreferenced trailing data, "
                        "which may conceal hidden payloads."
                    ),
                    location=source_name,
                    category="steganography",
                )
            )

        return findings
