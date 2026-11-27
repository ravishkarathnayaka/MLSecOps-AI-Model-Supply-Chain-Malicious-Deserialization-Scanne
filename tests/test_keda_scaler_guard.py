"""
Unit tests validating KEDA ScaledObject guard.
"""

import unittest
from admission_gate.keda_scaler_guard import KEDAScalerGuard
from scanner.rules.dangerous_symbols import RiskLevel


class TestKEDAScalerGuard(unittest.TestCase):
    def test_clean_scaled_object(self):
        obj = {
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "spec": {
                "minReplicaCount": 1,
                "maxReplicaCount": 16,
                "cooldownPeriod": 120,
                "triggers": [{"type": "prometheus", "authenticationRef": {"name": "prom-auth"}}],
            },
        }
        findings = KEDAScalerGuard.audit_scaled_object(obj)
        self.assertEqual(len(findings), 0)

    def test_excessive_replicas(self):
        obj = {
            "spec": {
                "maxReplicaCount": 500,  # > 64
                "cooldownPeriod": 120,
            }
        }
        findings = KEDAScalerGuard.audit_scaled_object(obj)
        self.assertTrue(any(f.rule_id == "KEDA-EXCESSIVE-MAX-REPLICA-COUNT" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_unauthenticated_external_trigger(self):
        obj = {
            "spec": {
                "maxReplicaCount": 4,
                "cooldownPeriod": 60,
                "triggers": [{"type": "external"}],
            }
        }
        findings = KEDAScalerGuard.audit_scaled_object(obj)
        self.assertTrue(any(f.rule_id == "KEDA-UNAUTHENTICATED-EXTERNAL-METRIC-TRIGGER" for f in findings))


if __name__ == "__main__":
    unittest.main()
