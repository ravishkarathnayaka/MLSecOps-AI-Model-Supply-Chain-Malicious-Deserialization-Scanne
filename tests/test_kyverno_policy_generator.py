"""
Unit tests validating Kubernetes Kyverno policy generator.
"""

import unittest
from admission_gate.kyverno_policy_generator import KyvernoPolicyGenerator


class TestKyvernoPolicyGenerator(unittest.TestCase):
    def test_signature_policy_generation(self):
        policy = KyvernoPolicyGenerator.generate_model_signature_policy(
            policy_name="verify-prod-models",
            allowed_issuer="https://accounts.google.com",
            required_subject_pattern="admin@example.com",
        )

        self.assertEqual(policy["apiVersion"], "kyverno.io/v1")
        self.assertEqual(policy["kind"], "ClusterPolicy")
        self.assertEqual(policy["metadata"]["name"], "verify-prod-models")
        rule = policy["spec"]["rules"][0]
        self.assertIn("verifyImages", rule)
        keyless = rule["verifyImages"][0]["attestors"][0]["entries"][0]["keyless"]
        self.assertEqual(keyless["issuer"], "https://accounts.google.com")

    def test_block_hostpath_policy(self):
        policy = KyvernoPolicyGenerator.generate_block_hostpath_model_policy()
        self.assertEqual(policy["spec"]["validationFailureAction"], "Enforce")
        rule = policy["spec"]["rules"][0]
        self.assertIn("disallow-host-path-volumes", rule["name"])


if __name__ == "__main__":
    unittest.main()
