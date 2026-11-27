"""
Unit tests validating OpenCL and SPIR-V binary kernel analyzer.
"""

import struct
import unittest
from scanner.analyzers.opencl_spirv_analyzer import OpenCLSPIRVAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestOpenCLSPIRVAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = OpenCLSPIRVAnalyzer()

    def test_valid_spirv_header(self):
        # Magic 0x07230203, version 1.3, generator 0, bound 10, schema 0
        header = struct.pack("<IIIII", 0x07230203, 0x00010300, 0, 10, 0)
        findings = self.analyzer.audit_spirv_bytes(header)
        self.assertEqual(len(findings), 0)

    def test_invalid_spirv_magic(self):
        header = struct.pack("<IIIII", 0x11223344, 0x00010300, 0, 10, 0)
        findings = self.analyzer.audit_spirv_bytes(header)
        self.assertTrue(any(f.rule_id == "SPIRV-INVALID-MAGIC-NUMBER" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_opencl_source_dangerous_pattern(self):
        source = "__kernel void add(__global float *a) { system(\"whoami\"); }"
        findings = self.analyzer.audit_opencl_kernel_source(source)
        self.assertTrue(any(f.rule_id == "OPENCL-UNSAFE-MEMORY-PATTERN" for f in findings))


if __name__ == "__main__":
    unittest.main()
