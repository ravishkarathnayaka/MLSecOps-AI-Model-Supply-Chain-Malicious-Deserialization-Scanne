"""
Unit tests validating Falco eBPF runtime rule generator.
"""

import unittest
from admission_gate.falco_runtime_rule_generator import FalcoRuntimeRuleGenerator


class TestFalcoRuntimeRuleGenerator(unittest.TestCase):
    def test_generate_default_rules(self):
        rules = FalcoRuntimeRuleGenerator.generate_inference_rules()
        self.assertEqual(len(rules), 3)
        self.assertEqual(rules[0]["priority"], "CRITICAL")
        self.assertIn("vllm/vllm-openai", rules[0]["condition"])
        self.assertIn("mlsecops", rules[0]["tags"])

    def test_custom_image_prefixes(self):
        rules = FalcoRuntimeRuleGenerator.generate_inference_rules(["corp.registry/custom-llm"])
        self.assertIn("corp.registry/custom-llm", rules[1]["condition"])


if __name__ == "__main__":
    unittest.main()
