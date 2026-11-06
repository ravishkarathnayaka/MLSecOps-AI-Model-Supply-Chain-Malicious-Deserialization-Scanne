"""
Unit tests validating rule suppression manager and false positive exceptions.
"""

import unittest
from scanner.core.reporter import Finding
from scanner.core.suppression_manager import SuppressionManager, SuppressionRule
from scanner.rules.dangerous_symbols import RiskLevel


class TestSuppressionManager(unittest.TestCase):
    def test_suppress_by_rule_and_path(self):
        f1 = Finding(
            rule_id="OPENVINO-CUSTOM-LAYER-CUSTOM",
            title="Custom layer",
            severity=RiskLevel.HIGH,
            description="Test custom op",
            location="test_models/safe_openvino.xml",
        )
        f2 = Finding(
            rule_id="ARBITRARY-CODE-EXECUTION-REDUCE",
            title="Pickle Injection",
            severity=RiskLevel.CRITICAL,
            description="Exploit",
            location="test_models/trojan.pkl",
        )

        rule = SuppressionRule(
            rule_id="OPENVINO-*",
            path_pattern="*safe_openvino.xml",
            justification="Verified internal custom layer",
        )
        mgr = SuppressionManager([rule])
        active = mgr.apply_suppressions([f1, f2])

        self.assertEqual(len(active), 1)
        self.assertEqual(active[0].rule_id, "ARBITRARY-CODE-EXECUTION-REDUCE")
        self.assertTrue(f1.details.get("suppressed"))
        self.assertEqual(f1.details.get("suppression_reason"), "Verified internal custom layer")

    def test_expired_suppression_ignored(self):
        f = Finding(
            rule_id="RULE-1",
            title="Test",
            severity=RiskLevel.LOW,
            description="desc",
            location="model.bin",
        )
        expired_rule = SuppressionRule(
            rule_id="RULE-1",
            expires="2020-01-01T00:00:00+00:00",  # Expired
            justification="Old exception",
        )
        mgr = SuppressionManager([expired_rule])
        active = mgr.apply_suppressions([f])
        self.assertEqual(len(active), 1)
        self.assertFalse(f.details.get("suppressed", False))


if __name__ == "__main__":
    unittest.main()
