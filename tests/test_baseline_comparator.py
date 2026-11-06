"""
Unit tests validating CLI baseline comparison mode.
"""

import json
import unittest
from cli.baseline_comparator import BaselineComparator
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestBaselineComparator(unittest.TestCase):
    def test_detect_net_new_finding(self):
        baseline_json = json.dumps({
            "findings": [
                {"rule_id": "RULE-OLD", "location": "models/legacy.pkl"}
            ]
        })

        f_old = Finding(
            rule_id="RULE-OLD",
            title="Old",
            severity=RiskLevel.MEDIUM,
            description="Pre-existing issue",
            location="models/legacy.pkl",
        )
        f_new = Finding(
            rule_id="RULE-NEW-TROJAN",
            title="New Trojan",
            severity=RiskLevel.CRITICAL,
            description="Newly introduced backdoor",
            location="models/new_model.pt",
        )

        diff = BaselineComparator.compare_against_baseline([f_old, f_new], baseline_json)
        self.assertEqual(diff["pre_existing_count"], 1)
        self.assertEqual(diff["net_new_count"], 1)
        self.assertEqual(diff["net_new_findings"][0].rule_id, "RULE-NEW-TROJAN")
        self.assertTrue(diff["should_fail"])

    def test_zero_new_findings_passes(self):
        baseline_json = json.dumps({
            "findings": [
                {"rule_id": "RULE-OLD", "location": "models/legacy.pkl"}
            ]
        })
        f_old = Finding(
            rule_id="RULE-OLD",
            title="Old",
            severity=RiskLevel.MEDIUM,
            description="Pre-existing issue",
            location="models/legacy.pkl",
        )
        diff = BaselineComparator.compare_against_baseline([f_old], baseline_json)
        self.assertEqual(diff["net_new_count"], 0)
        self.assertFalse(diff["should_fail"])


if __name__ == "__main__":
    unittest.main()
