"""
Unit tests validating In-Toto v1.0 AI supply chain attestation generator.
"""

import unittest
from scanner.provenance.in_toto_ai_attestation import InTotoAIAttestationGenerator


class TestInTotoAIAttestationGenerator(unittest.TestCase):
    def test_generate_scan_statement(self):
        stmt = InTotoAIAttestationGenerator.generate_scan_statement(
            model_name="mistral-7b-v0.1.safetensors",
            model_sha256="1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            passed=True,
        )

        self.assertEqual(stmt["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(stmt["subject"][0]["name"], "mistral-7b-v0.1.safetensors")
        self.assertEqual(stmt["predicate"]["result"]["status"], "PASSED")
        self.assertTrue(stmt["predicate"]["result"]["policyAdherence"])

    def test_generate_step_link(self):
        materials = {"input_data.csv": "hash_csv", "weights.bin": "hash_weights"}
        products = {"quantized_model.gguf": "hash_gguf"}
        link = InTotoAIAttestationGenerator.generate_step_link(
            step_name="quantization",
            materials=materials,
            products=products,
            command=["llama-quantize", "weights.bin", "quantized_model.gguf", "Q4_K_M"],
        )

        self.assertEqual(link["_type"], "link")
        self.assertEqual(link["name"], "quantization")
        self.assertIn("input_data.csv", link["materials"])
        self.assertIn("quantized_model.gguf", link["products"])


if __name__ == "__main__":
    unittest.main()
