"""
Unit tests validating risk trend aggregator.
"""

import unittest
from scanner.core.risk_trend_aggregator import RiskTrendAggregator


class TestRiskTrendAggregator(unittest.TestCase):
    def test_improving_trend(self):
        snaps = [
            {"release": "v1.0", "severity_counts": {"CRITICAL": 1, "HIGH": 2}},  # 20.0
            {"release": "v1.1", "severity_counts": {"CRITICAL": 0, "HIGH": 1}},  # 5.0
        ]
        result = RiskTrendAggregator.analyze_trend(snaps)
        self.assertEqual(result["status"], "IMPROVING")
        self.assertFalse(result["regression_detected"])
        self.assertEqual(result["delta"], -15.0)

    def test_regression_detected(self):
        snaps = [
            {"release": "v1.0", "severity_counts": {"LOW": 2}},  # 1.0
            {"release": "v1.1", "severity_counts": {"CRITICAL": 1}},  # 10.0
        ]
        result = RiskTrendAggregator.analyze_trend(snaps)
        self.assertEqual(result["status"], "REGRESSION")
        self.assertTrue(result["regression_detected"])
        self.assertEqual(result["delta"], 9.0)


if __name__ == "__main__":
    unittest.main()
