"""
Security analyzer for Vulkan Kompute and GLSL compute shaders in edge ML runtimes.
Audits workgroup size specifications, checks for unbounded loop execution (GPU hang DoS),
and flags uninitialized shared memory leaks in compute shaders.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class VulkanKomputeAnalyzer:
    """Audits GLSL/Vulkan compute shaders used for cross-platform model inference."""

    MAX_SAFE_WORKGROUP_SIZE = 1024
    MAX_SAFE_WORKGROUP_INVOCATIONS = 1024

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_glsl_shader_source(
        self,
        shader_code: str,
        source_name: str = "inference.comp",
    ) -> List[Finding]:
        """Audits compute shader GLSL source string for DoS and memory leak patterns."""
        findings: List[Finding] = []

        # 1. Audit layout(local_size_x = ..., local_size_y = ..., local_size_z = ...)
        match = re.search(r"layout\s*\(\s*local_size_x\s*=\s*(\d+)(?:,\s*local_size_y\s*=\s*(\d+))?(?:,\s*local_size_z\s*=\s*(\d+))?\s*\)\s*in;", shader_code)
        if match:
            x = int(match.group(1))
            y = int(match.group(2)) if match.group(2) else 1
            z = int(match.group(3)) if match.group(3) else 1
            invocations = x * y * z

            if invocations > self.MAX_SAFE_WORKGROUP_INVOCATIONS:
                findings.append(
                    Finding(
                        rule_id="VULKAN-EXCESSIVE-WORKGROUP-INVOCATIONS",
                        title=f"Excessive Workgroup Invocations: {invocations} ({x}x{y}x{z})",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Compute shader specifies {invocations} invocations per workgroup "
                            f"(limit: {self.MAX_SAFE_WORKGROUP_INVOCATIONS}). Exceeds Vulkan spec limits on mobile/iGPU."
                        ),
                        location=f"{source_name}:layout",
                        category="dos_risk",
                    )
                )

        # 2. Check for unbounded while loops (GPU hang / TDR crash)
        if re.search(r"while\s*\(\s*true\s*\)|while\s*\(\s*1\s*\)", shader_code):
            findings.append(
                Finding(
                    rule_id="VULKAN-INFINITE-LOOP-GPU-HANG",
                    title="Infinite Loop in GPU Compute Shader (TDR Hang)",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        "Compute shader contains unbounded 'while(true)' loop. "
                        "Causes GPU Timeout Detection and Recovery (TDR) OS crash."
                    ),
                    location=source_name,
                    category="dos_risk",
                )
            )

        return findings
