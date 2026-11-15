"""
Unit tests validating OASIS CSAF 2.0 security advisory generator.
"""

import unittest
from scanner.provenance.csaf_generator import CSAF2Generator
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestCSAF2Generator(unittest.TestCase):
    def setUp(self):
        self.generator = CSAF2Generator()

    def test_generate_csaf_document(self):
        findings = [
            Finding(
                rule_id="PICKLE-OS-SYSTEM-INJECTION",
                title="Arbitrary Code Execution in Pickle",
                severity=RiskLevel.CRITICAL,
                description="Detected posix os.system callable.",
                location="model.pkl",
                category="deserialization",
            )
        ]

        doc = self.generator.generate_advisory(
            tracking_id="ADVISORY-2026-001",
            title="Critical Deserialization Risk in PyTorch Checkpoint",
            findings=findings,
            model_product_id="MODEL-LLAMA-8B",
            model_name="Llama-3-8B",
        )

        self.assertEqual(doc["document"]["category"], "csaf_security_advisory")
        self.assertEqual(doc["document"]["csaf_version"], "2.0")
        self.assertEqual(doc["document"]["tracking"]["id"], "ADVISORY-2026-001")
        self.assertEqual(len(doc["vulnerabilities"]), 1)
        vuln = doc["vulnerabilities"][0]
        self.assertEqual(vuln["scores"][0]["cvss_v3"]["baseScore"], 9.8)
        self.assertIn("MODEL-LLAMA-8B", vuln["product_status"]["known_affected"])


if __name__ == "__main__":
    unittest.main()
