"""
Unit tests validating WebGPU / WGSL browser inference analyzer.
"""

import unittest
from scanner.analyzers.webgpu_onnx_analyzer import WebGPUONNXAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestWebGPUONNXAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = WebGPUONNXAnalyzer()

    def test_clean_wgsl_shader(self):
        shader = """
var<workgroup> tile: array<f32, 256>;
@compute @workgroup_size(16, 16)
fn main() {
    for (var i = 0u; i < 16u; i++) {
        tile[i] = 1.0;
    }
}
"""
        findings = self.analyzer.audit_wgsl_shader(shader)
        self.assertEqual(len(findings), 0)

    def test_unbounded_wgsl_loop(self):
        shader = "@compute fn main() { loop { var x = 1; } }"
        findings = self.analyzer.audit_wgsl_shader(shader)
        self.assertTrue(any(f.rule_id == "WEBGPU-UNBOUNDED-WGSL-LOOP" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_insecure_wasm_url(self):
        manifest = {"model_lib_url": "http://cdn.untrusted.local/llama3-webgpu.wasm"}
        findings = self.analyzer.audit_browser_manifest(manifest)
        self.assertTrue(any(f.rule_id == "WEBGPU-INSECURE-WASM-URL" for f in findings))


if __name__ == "__main__":
    unittest.main()
