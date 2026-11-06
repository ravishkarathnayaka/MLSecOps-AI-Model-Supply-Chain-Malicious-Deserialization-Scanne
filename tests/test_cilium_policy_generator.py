"""
Unit tests validating Cilium NetworkPolicy manifest generator.
"""

import unittest
import yaml
from admission_gate.cilium_policy_generator import CiliumPolicyGenerator


class TestCiliumPolicyGenerator(unittest.TestCase):
    def test_generate_default_policy(self):
        yaml_str = CiliumPolicyGenerator.generate_egress_isolation_policy()
        data = yaml.safe_load(yaml_str)
        self.assertEqual(data["apiVersion"], "cilium.io/v2")
        self.assertEqual(data["kind"], "CiliumNetworkPolicy")
        self.assertEqual(data["metadata"]["namespace"], "ml-serving")
        self.assertIn("egress", data["spec"])

    def test_custom_parameters(self):
        yaml_str = CiliumPolicyGenerator.generate_egress_isolation_policy(
            policy_name="custom-egress",
            namespace="production-inference",
            pod_app_label="triton-server",
        )
        data = yaml.safe_load(yaml_str)
        self.assertEqual(data["metadata"]["name"], "custom-egress")
        self.assertEqual(data["metadata"]["namespace"], "production-inference")
        self.assertEqual(data["spec"]["endpointSelector"]["matchLabels"]["app.kubernetes.io/name"], "triton-server")


if __name__ == "__main__":
    unittest.main()
