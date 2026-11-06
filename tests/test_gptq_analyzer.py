"""
Unit tests validating GPTQ static quantization security analysis.
"""

import json
import unittest
from scanner.analyzers.gptq_analyzer import GPTQAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestGPTQAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = GPTQAnalyzer()

    def test_clean_gptq_config(self):
        cfg = {"bits": 4, "group_size": 128, "desc_act": True}
        findings = self.analyzer.validate_quant_config(json.dumps(cfg))
        self.assertEqual(len(findings), 0)

    def test_invalid_bitwidth_flagged(self):
        cfg = {"bits": 5, "group_size": 128}
        findings = self.analyzer.validate_quant_config(json.dumps(cfg))
        self.assertTrue(any(f.rule_id == "GPTQ-INVALID-BITWIDTH" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_g_idx_valid_bounds(self):
        g_idx = [0, 0, 1, 1, 2, 2, 3, 3]
        findings = self.analyzer.validate_g_idx_bounds(g_idx, num_groups=4)
        self.assertEqual(len(findings), 0)

    def test_g_idx_out_of_bounds_flagged(self):
        # 10 is out of bounds for num_groups=4
        g_idx = [0, 1, 10, 2]
        findings = self.analyzer.validate_g_idx_bounds(g_idx, num_groups=4, layer_name="model.layers.0.g_idx")
        self.assertTrue(any(f.rule_id == "GPTQ-GIDX-BUFFER-OVERRUN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
