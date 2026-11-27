"""
Unit tests validating Vulkan Kompute and GLSL compute shader analyzer.
"""

import unittest
from scanner.analyzers.vulkan_kompute_analyzer import VulkanKomputeAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestVulkanKomputeAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = VulkanKomputeAnalyzer()

    def test_clean_compute_shader(self):
        code = """
#version 450
layout (local_size_x = 16, local_size_y = 16) in;
void main() {}
"""
        findings = self.analyzer.audit_glsl_shader_source(code)
        self.assertEqual(len(findings), 0)

    def test_excessive_workgroup_size(self):
        code = "layout (local_size_x = 64, local_size_y = 64) in;"  # 4096 > 1024
        findings = self.analyzer.audit_glsl_shader_source(code)
        self.assertTrue(any(f.rule_id == "VULKAN-EXCESSIVE-WORKGROUP-INVOCATIONS" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_infinite_loop_tdr(self):
        code = "void main() { while(true) { do_work(); } }"
        findings = self.analyzer.audit_glsl_shader_source(code)
        self.assertTrue(any(f.rule_id == "VULKAN-INFINITE-LOOP-GPU-HANG" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
