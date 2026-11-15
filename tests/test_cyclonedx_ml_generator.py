"""
Unit tests validating CycloneDX 1.6 ML-BOM generator.
"""

import unittest
from scanner.provenance.cyclonedx_ml_generator import CycloneDXMLGenerator
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestCycloneDXMLGenerator(unittest.TestCase):
    def setUp(self):
        self.generator = CycloneDXMLGenerator()

    def test_generate_basic_bom(self):
        bom = self.generator.generate_ml_bom(
            model_name="bert-base-uncased",
            version="1.2.0",
            sha256_hash="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            dataset_name="wikipedia-en",
            hyperparameters={"learning_rate": 2e-5, "epochs": 3},
        )

        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertIn("components", bom)
        self.assertEqual(len(bom["components"]), 2)
        self.assertEqual(bom["components"][0]["name"], "bert-base-uncased")
        self.assertEqual(bom["components"][1]["name"], "wikipedia-en")

    def test_bom_with_vulnerabilities(self):
        findings = [
            Finding(
                rule_id="PICKLE-RCE-DETECTED",
                title="Arbitrary Code Execution via Pickle",
                severity=RiskLevel.CRITICAL,
                description="Detected posix subprocess spawn.",
                location="model.pkl",
                category="deserialization",
            )
        ]
        bom = self.generator.generate_ml_bom(
            model_name="risky-model",
            findings=findings,
        )
        self.assertIn("vulnerabilities", bom)
        self.assertEqual(len(bom["vulnerabilities"]), 1)
        vuln = bom["vulnerabilities"][0]
        self.assertEqual(vuln["id"], "PICKLE-RCE-DETECTED")
        self.assertEqual(vuln["ratings"][0]["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
