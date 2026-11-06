"""
Unit tests validating Calico GlobalNetworkPolicy manifest generator.
"""

import unittest
import yaml
from admission_gate.calico_policy_generator import CalicoPolicyGenerator


class TestCalicoPolicyGenerator(unittest.TestCase):
    def test_generate_default_policy(self):
        yaml_str = CalicoPolicyGenerator.generate_airgap_policy()
        data = yaml.safe_load(yaml_str)
        self.assertEqual(data["apiVersion"], "projectcalico.org/v3")
        self.assertEqual(data["kind"], "GlobalNetworkPolicy")
        self.assertEqual(data["metadata"]["name"], "airgap-inference-workloads")
        self.assertIn("Egress", data["spec"]["types"])

    def test_custom_selector(self):
        yaml_str = CalicoPolicyGenerator.generate_airgap_policy(
            policy_name="custom-airgap",
            selector="app == 'llm-serving'",
        )
        data = yaml.safe_load(yaml_str)
        self.assertEqual(data["metadata"]["name"], "custom-airgap")
        self.assertEqual(data["spec"]["selector"], "app == 'llm-serving'")


if __name__ == "__main__":
    unittest.main()
