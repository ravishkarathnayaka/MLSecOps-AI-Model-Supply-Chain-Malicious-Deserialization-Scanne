"""
Unit tests validating OPA Rego policy generator for Kubernetes admission gates.
"""

import unittest
from admission_gate.opa_rego_generator import OPARegoPolicyGenerator


class TestOPARegoGenerator(unittest.TestCase):
    def test_generate_default_rego(self):
        rego = OPARegoPolicyGenerator.generate_rego_policy()
        self.assertIn("package mlsecops.admission", rego)
        self.assertIn("default allow = false", rego)
        self.assertIn(".safetensors", rego)
        self.assertIn(".pkl", rego)
        self.assertIn("mlsecops.io/verified", rego)

    def test_custom_allowed_extensions(self):
        rego = OPARegoPolicyGenerator.generate_rego_policy(
            package_name="custom.gate",
            allowed_extensions=[".onnx"],
            enforce_verified_annotation=False,
        )
        self.assertIn("package custom.gate", rego)
        self.assertIn('allowed_model_extensions := {".onnx"}', rego)


if __name__ == "__main__":
    unittest.main()
