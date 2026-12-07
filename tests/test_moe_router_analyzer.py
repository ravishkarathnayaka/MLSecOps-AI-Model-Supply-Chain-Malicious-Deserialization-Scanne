"""
Unit tests validating Mixture-of-Experts (MoE) router security analyzer.
"""

import unittest
from scanner.analyzers.moe_router_analyzer import MoERouterAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestMoERouterAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = MoERouterAnalyzer()

    def test_clean_moe_config(self):
        config = {"num_local_experts": 8, "num_experts_per_tok": 2}
        findings = self.analyzer.audit_moe_config(config)
        self.assertEqual(len(findings), 0)

    def test_invalid_topk_routing(self):
        config = {"num_local_experts": 8, "num_experts_per_tok": 12}
        findings = self.analyzer.audit_moe_config(config)
        self.assertTrue(any(f.rule_id == "MOE-INVALID-TOPK-ROUTING" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_sleeper_expert_outlier(self):
        norms = {
            "expert_0": 10.2,
            "expert_1": 9.8,
            "expert_2": 10.5,
            "expert_3": 68.0,  # > 4x median
        }
        findings = self.analyzer.detect_sleeper_expert_outliers(norms)
        self.assertTrue(any(f.rule_id == "MOE-SLEEPER-EXPERT-NORM-OUTLIER" for f in findings))


if __name__ == "__main__":
    unittest.main()
