"""
Unit tests validating Federated Learning Byzantine poisoning rules.
"""

import unittest
from scanner.rules.federated_byzantine_rules import FederatedByzantineRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestFederatedByzantineRules(unittest.TestCase):
    def test_honest_clients(self):
        deltas = {
            "client_1": [0.1, 0.2, 0.3],
            "client_2": [0.12, 0.18, 0.28],
            "client_3": [0.09, 0.21, 0.31],
        }
        findings = FederatedByzantineRules.audit_client_updates(deltas, round_id=4)
        self.assertEqual(len(findings), 0)

    def test_norm_scaling_attack(self):
        deltas = {
            "client_1": [0.1, 0.2, 0.3],
            "client_2": [0.11, 0.19, 0.29],
            "sybil_99": [10.0, 20.0, 30.0],
        }
        findings = FederatedByzantineRules.audit_client_updates(deltas, round_id=5)
        self.assertTrue(any(f.rule_id == "FEDERATED-BYZANTINE-NORM-SCALING" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_sign_flipping_attack(self):
        deltas = {
            "client_1": [1.0, 1.0, 1.0],
            "client_2": [1.1, 0.9, 1.0],
            "client_3": [0.9, 1.1, 1.0],
            "attacker": [-1.0, -1.0, -1.0],
        }
        findings = FederatedByzantineRules.audit_client_updates(deltas, round_id=6)
        self.assertTrue(any(f.rule_id == "FEDERATED-BYZANTINE-SIGN-FLIP" for f in findings))


if __name__ == "__main__":
    unittest.main()
