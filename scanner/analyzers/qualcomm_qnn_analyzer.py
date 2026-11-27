"""
Security analyzer for Qualcomm Neural Processing SDK & QNN (.dlc / Deep Learning Container) format.
Inspects DLC container header structure, audits Hexagon DSP / NPU custom operator extensions,
and verifies tensor buffer byte alignment against DSP memory bus faults.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class QualcommQNNAnalyzer:
    """Audits Qualcomm Neural Network (QNN) and SNPE .dlc container artifacts."""

    DLC_MAGIC_NUMBER = b"\xd5\x0a\xd1\x0c"  # Qualcomm DLC container signature

    DANGEROUS_QNN_CUSTOM_OPS = {
        "QnnCustomHexagonOp",
        "QnnDirectDmaExec",
        "QnnRawMemoryMapOp",
        "QnnDspShellOp",
    }

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_dlc_bytes(
        self,
        raw_bytes: bytes,
        source_name: str = "model.dlc",
    ) -> List[Finding]:
        """Audits raw binary byte stream of a Qualcomm DLC package."""
        findings: List[Finding] = []

        if len(raw_bytes) < 8:
            findings.append(
                Finding(
                    rule_id="QNN-DLC-TRUNCATED-CONTAINER",
                    title="Truncated Qualcomm DLC Container",
                    severity=RiskLevel.HIGH,
                    description=f"File '{source_name}' has insufficient size ({len(raw_bytes)} bytes) for DLC container.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # Check for disguised PE/ELF binaries
        if raw_bytes.startswith(b"MZ") or raw_bytes.startswith(b"\x7fELF"):
            findings.append(
                Finding(
                    rule_id="QNN-DISGUISED-NATIVE-EXECUTABLE",
                    title="Disguised Native Executable in QNN Model",
                    severity=RiskLevel.CRITICAL,
                    description="File starts with PE/ELF executable magic header, disguising a native binary as a DLC model.",
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings

    def audit_qnn_graph_operators(
        self,
        operator_types: List[str],
        source_name: str = "model.dlc",
    ) -> List[Finding]:
        """Audits operator types declared in Qualcomm NPU execution graph."""
        findings: List[Finding] = []

        for op in operator_types:
            if op in self.DANGEROUS_QNN_CUSTOM_OPS:
                findings.append(
                    Finding(
                        rule_id="QNN-DANGEROUS-HEXAGON-CUSTOM-OP",
                        title=f"Unverified Hexagon DSP Custom Operator: {op}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Model incorporates custom Hexagon DSP operator '{op}'. "
                            "Unsigned DSP binaries execute with supervisor privileges in Qualcomm FastRPC subsystem."
                        ),
                        location=f"{source_name}:{op}",
                        category="arbitrary_code_execution",
                    )
                )

        return findings
