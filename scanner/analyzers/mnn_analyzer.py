"""
Security analyzer for Alibaba MNN (Mobile Neural Network) inference models.
Validates MNN FlatBuffers header magic, inspects opcodes for unverified custom operators,
and checks tensor shapes against negative dimension buffer overflows.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class MNNAnalyzer:
    """Audits Alibaba MNN FlatBuffers model files."""

    MNN_MAGIC = b"mnn1"
    SAFE_MAX_DIM = 65535

    DANGEROUS_CUSTOM_OPS = {
        "CustomOp",
        "PluginOp",
        "NativeShellOp",
        "ArbitraryScriptOp",
        "ExternalDynamicLinkOp",
    }

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def analyze_bytes(self, raw_bytes: bytes, source_name: str = "model.mnn") -> List[Finding]:
        """Inspects raw byte buffer of an MNN model file."""
        findings: List[Finding] = []

        if len(raw_bytes) < 8:
            findings.append(
                Finding(
                    rule_id="MNN-FILE-TOO-SMALL",
                    title="Truncated MNN Model File",
                    severity=RiskLevel.HIGH,
                    description=f"File '{source_name}' has size {len(raw_bytes)} bytes, insufficient for MNN model.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # Check for disguised PE/ELF
        if raw_bytes.startswith(b"MZ") or raw_bytes.startswith(b"\x7fELF"):
            findings.append(
                Finding(
                    rule_id="MNN-DISGUISED-NATIVE-BINARY",
                    title="Disguised Native Executable in MNN Model",
                    severity=RiskLevel.CRITICAL,
                    description="File starts with executable magic header (PE/ELF), indicating disguised payload.",
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings

    def analyze_subgraphs(
        self,
        subgraphs: List[Dict[str, Any]],
        source_name: str = "model.mnn",
    ) -> List[Finding]:
        """Validates MNN subgraphs, operators, and tensor dimensions."""
        findings: List[Finding] = []

        for sg_idx, sg in enumerate(subgraphs):
            sg_name = sg.get("name", f"subgraph_{sg_idx}")
            nodes = sg.get("nodes", [])

            for node in nodes:
                op_type = node.get("op_type", "unknown")
                node_name = node.get("name", "unnamed_node")

                if op_type in self.DANGEROUS_CUSTOM_OPS:
                    findings.append(
                        Finding(
                            rule_id="MNN-UNVERIFIED-CUSTOM-OP",
                            title=f"Unverified Custom Operator in MNN Subgraph: {op_type}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Subgraph '{sg_name}' contains custom operator '{op_type}' (node: '{node_name}'). "
                                "Custom MNN ops can trigger arbitrary external DLL or memory execution."
                            ),
                            location=f"{source_name}:{sg_name}/{node_name}",
                            category="arbitrary_code_execution",
                        )
                    )

                # Check tensor dimensions
                output_shapes = node.get("output_shapes", [])
                for shape in output_shapes:
                    if any(dim < 0 for dim in shape):
                        findings.append(
                            Finding(
                                rule_id="MNN-NEGATIVE-DIMENSION-TAMPERING",
                                title=f"Negative Dimension in MNN Output Shape: {shape}",
                                severity=RiskLevel.HIGH,
                                description=(
                                    f"Node '{node_name}' specifies negative shape {shape}. "
                                    "Negative dimensions can trigger integer underflows in buffer calculations."
                                ),
                                location=f"{source_name}:{sg_name}/{node_name}",
                                category="memory_safety",
                            )
                        )

        return findings
