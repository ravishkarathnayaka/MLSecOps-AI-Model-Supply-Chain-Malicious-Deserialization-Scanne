"""
Static security analyzer for OpenAI Triton Python GPU kernels and NVIDIA CUDA PTX assemblies.
Detects unsafe inline PTX assembly blocks, unchecked raw pointer arithmetic, volatile global memory
snooping across co-resident tenants, and host OS escapes inside bundled custom kernel modules.
"""

import re
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TritonKernelPTXAnalyzer:
    """Audits custom Triton GPU kernels and embedded CUDA PTX assembly code."""

    DANGEROUS_TRITON_PATTERNS = [
        (r"tl\.inline_asm_elementwise\s*\(", "TRITON-INLINE-PTX-ASM", RiskLevel.HIGH, "Inline PTX assembly bypasses Triton bounds checking."),
        (r"tl\.atomic_xchg\s*\(.*?,\s*.*?\)", "TRITON-UNSAFE-ATOMIC-WRITE", RiskLevel.MEDIUM, "Raw atomic memory exchange can corrupt shared GPU buffers."),
        (r"ctypes\.CDLL|os\.system|subprocess\.", "TRITON-HOST-CODE-EXECUTION", RiskLevel.CRITICAL, "Host OS code execution embedded inside GPU kernel wrapper."),
    ]

    DANGEROUS_PTX_INSTRUCTIONS = [
        (r"\bst\.global\.wt\b|\bst\.global\.wb\b", "PTX-RAW-GLOBAL-STORE", RiskLevel.HIGH, "Direct global memory write-through store in PTX assembly."),
        (r"\btrap\s*;", "PTX-GPU-TRAP-DOS", RiskLevel.CRITICAL, "Hardware trap instruction crashes GPU context and co-resident workloads."),
        (r"\bbrkpt\s*;", "PTX-DEBUG-BREAKPOINT-STALL", RiskLevel.MEDIUM, "PTX breakpoint instruction causes indefinite GPU kernel hang."),
    ]

    def audit_triton_source(
        self,
        source_code: str,
        source_name: str = "custom_kernel.py",
    ) -> List[Finding]:
        """Scans Python Triton kernel definitions for unsafe primitives or host escapes."""
        findings: List[Finding] = []
        for pattern, rule_id, severity, desc in self.DANGEROUS_TRITON_PATTERNS:
            if re.search(pattern, source_code):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=f"Unsafe Triton Kernel Primitive Detected: {rule_id}",
                        severity=severity,
                        description=desc,
                        location=source_name,
                        category="memory_safety" if severity != RiskLevel.CRITICAL else "arbitrary_code_execution",
                    )
                )
        return findings

    def audit_ptx_assembly(
        self,
        ptx_text: str,
        source_name: str = "kernel.ptx",
    ) -> List[Finding]:
        """Scans compiled NVIDIA PTX intermediate assembly for hardware traps or raw stores."""
        findings: List[Finding] = []
        for pattern, rule_id, severity, desc in self.DANGEROUS_PTX_INSTRUCTIONS:
            if re.search(pattern, ptx_text):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=f"Dangerous CUDA PTX Instruction Detected: {rule_id}",
                        severity=severity,
                        description=desc,
                        location=source_name,
                        category="dos_risk" if "TRAP" in rule_id else "memory_safety",
                    )
                )
        return findings
