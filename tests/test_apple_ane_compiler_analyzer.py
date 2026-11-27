"""
Unit tests validating Apple ANE compiled model analyzer.
"""

import unittest
from scanner.analyzers.apple_ane_compiler_analyzer import AppleANECompilerAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestAppleANECompilerAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = AppleANECompilerAnalyzer()

    def test_clean_weight_bytes(self):
        raw = b"\x00\x00\x00\x00\x11\x22\x33\x44"
        findings = self.analyzer.audit_raw_asset_bytes(raw)
        self.assertEqual(len(findings), 0)

    def test_disguised_macho_binary(self):
        raw = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"  # Mach-O 64-bit Little Endian
        findings = self.analyzer.audit_raw_asset_bytes(raw, "weights.bin")
        self.assertTrue(any(f.rule_id == "ANE-DISGUISED-MACHO-BINARY" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_custom_dylib_layer(self):
        config = {
            "layers": [
                {"name": "conv1", "type": "convolution"},
                {"name": "hack", "type": "dylib_layer"},
            ]
        }
        findings = self.analyzer.audit_espresso_net_json(config)
        self.assertTrue(any(f.rule_id == "ANE-DANGEROUS-CUSTOM-LAYER" for f in findings))


if __name__ == "__main__":
    unittest.main()
