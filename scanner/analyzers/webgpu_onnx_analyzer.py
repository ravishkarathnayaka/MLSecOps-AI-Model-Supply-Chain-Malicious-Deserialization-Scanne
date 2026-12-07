"""
Static security analyzer for WebGPU / WGSL browser-based ML inference bundles (WebLLM, ONNX Runtime Web).
Audits WGSL compute shaders for unbounded loops, workgroup memory exhaustion, and unsafe
external script/WASM fetch URLs inside client-side model manifests.
"""

import re
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class WebGPUONNXAnalyzer:
    """Audits WebGPU WGSL shaders and browser ML model manifest configurations."""

    MAX_SAFE_WORKGROUP_BYTES = 32768  # 32 KB standard WebGPU workgroup storage limit

    def audit_wgsl_shader(
        self,
        wgsl_code: str,
        source_name: str = "matmul.wgsl",
    ) -> List[Finding]:
        """Scans WGSL compute shader source for browser GPU hang or memory exhaustion traps."""
        findings: List[Finding] = []

        # 1. Detect unbounded loops in WGSL (`loop {` without `break`)
        if re.search(r"\bloop\s*\{", wgsl_code) and "break" not in wgsl_code:
            findings.append(
                Finding(
                    rule_id="WEBGPU-UNBOUNDED-WGSL-LOOP",
                    title="Unbounded Loop in WebGPU WGSL Compute Shader",
                    severity=RiskLevel.CRITICAL,
                    description="WGSL shader contains 'loop { ... }' without break termination, crashing browser GPU process.",
                    location=source_name,
                    category="dos_risk",
                )
            )

        # 2. Check oversized workgroup shared arrays: var<workgroup> buf: array<f32, 16384>;
        match = re.search(r"var<workgroup>\s+\w+\s*:\s*array<\s*(?:f32|u32|i32)\s*,\s*(\d+)\s*>", wgsl_code)
        if match:
            elem_count = int(match.group(1))
            if elem_count * 4 > self.MAX_SAFE_WORKGROUP_BYTES:
                findings.append(
                    Finding(
                        rule_id="WEBGPU-EXCESSIVE-WORKGROUP-MEMORY",
                        title=f"Excessive WGSL Workgroup Shared Memory: {elem_count * 4} bytes",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"WGSL workgroup array requires {elem_count * 4} bytes, exceeding standard "
                            f"WebGPU limit of {self.MAX_SAFE_WORKGROUP_BYTES} bytes."
                        ),
                        location=source_name,
                        category="dos_risk",
                    )
                )

        return findings

    def audit_browser_manifest(
        self,
        manifest: Dict[str, Any],
        source_name: str = "mlc-chat-config.json",
    ) -> List[Finding]:
        """Audits WebLLM / browser model manifests for insecure remote WASM library URLs."""
        findings: List[Finding] = []

        wasm_url = manifest.get("model_lib_url", "") or manifest.get("wasm_url", "")
        if isinstance(wasm_url, str) and wasm_url.startswith("http://"):
            findings.append(
                Finding(
                    rule_id="WEBGPU-INSECURE-WASM-URL",
                    title="Plaintext HTTP URL for Browser WASM Inference Runtime",
                    severity=RiskLevel.HIGH,
                    description=f"Manifest loads executable WASM runtime over unencrypted HTTP: '{wasm_url}'.",
                    location=f"{source_name}:model_lib_url",
                    category="supply_chain_risk",
                )
            )

        return findings
