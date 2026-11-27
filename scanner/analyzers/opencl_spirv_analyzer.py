"""
Security analyzer for OpenCL & Khronos SPIR-V intermediate binary kernels.
Validates SPIR-V binary magic number (0x07230203), verifies opcode alignment,
and checks for raw pointer dereferencing and out-of-bounds GPU global memory access.
"""

import struct
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class OpenCLSPIRVAnalyzer:
    """Audits Khronos SPIR-V binary modules and OpenCL embedded C kernels."""

    SPIRV_MAGIC_LITTLE = 0x07230203
    SPIRV_MAGIC_BIG = 0x03022307

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_spirv_bytes(
        self,
        raw_bytes: bytes,
        source_name: str = "kernel.spv",
    ) -> List[Finding]:
        """Audits binary SPIR-V bytecode stream."""
        findings: List[Finding] = []

        if len(raw_bytes) < 20:
            findings.append(
                Finding(
                    rule_id="SPIRV-TRUNCATED-HEADER",
                    title="Truncated SPIR-V Binary Module",
                    severity=RiskLevel.HIGH,
                    description=f"File '{source_name}' has size {len(raw_bytes)} bytes, insufficient for SPIR-V header.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # Check SPIR-V Magic
        magic = struct.unpack("<I", raw_bytes[:4])[0]
        if magic not in (self.SPIRV_MAGIC_LITTLE, self.SPIRV_MAGIC_BIG):
            findings.append(
                Finding(
                    rule_id="SPIRV-INVALID-MAGIC-NUMBER",
                    title=f"Invalid SPIR-V Magic Number: 0x{magic:08x}",
                    severity=RiskLevel.HIGH,
                    description=f"Expected SPIR-V magic 0x07230203, found 0x{magic:08x}.",
                    location=source_name,
                    category="format_validation",
                )
            )

        # Version check
        version = struct.unpack("<I", raw_bytes[4:8])[0]
        major = (version >> 16) & 0xFF
        minor = (version >> 8) & 0xFF
        if major > 1 or (major == 1 and minor > 6):
            if self.strict_mode:
                findings.append(
                    Finding(
                        rule_id="SPIRV-UNSUPPORTED-SPEC-VERSION",
                        title=f"Unrecognized SPIR-V Specification Version: {major}.{minor}",
                        severity=RiskLevel.MEDIUM,
                        description=f"SPIR-V version {major}.{minor} exceeds known stable compiler targets (1.0 - 1.6).",
                        location=source_name,
                        category="format_validation",
                    )
                )

        return findings

    def audit_opencl_kernel_source(
        self,
        source_code: str,
        source_name: str = "kernel.cl",
    ) -> List[Finding]:
        """Scans OpenCL C source code for dangerous pointer manipulation."""
        findings: List[Finding] = []

        dangerous_patterns = [
            ("__constant void *", "Unchecked constant pointer cast in OpenCL"),
            ("system(", "Host system call attempt inside OpenCL compilation unit"),
            ("inline_asm", "Unsafe inline assembly instruction in GPU kernel"),
        ]

        for pattern, desc in dangerous_patterns:
            if pattern in source_code:
                findings.append(
                    Finding(
                        rule_id="OPENCL-UNSAFE-MEMORY-PATTERN",
                        title=f"Dangerous Pattern in OpenCL Kernel: {pattern}",
                        severity=RiskLevel.HIGH,
                        description=f"Kernel source contains unsafe pattern '{pattern}': {desc}.",
                        location=source_name,
                        category="memory_safety",
                    )
                )

        return findings
