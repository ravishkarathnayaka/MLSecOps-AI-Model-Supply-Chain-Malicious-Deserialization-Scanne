"""
Unit tests validating NVIDIA NIM & NGC registry auditor.
"""

import unittest
from scanner.integrations.nvidia_nim_registry_auditor import NVIDIANIMRegistryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestNVIDIANIMRegistryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = NVIDIANIMRegistryAuditor()

    def test_clean_nim_manifest(self):
        manifest = {
            "image": "nvcr.io/nim/meta/llama-3.1-8b-instruct@sha256:1234567890abcdef",
            "env": {"NGC_API_KEY": "${SECRET_NGC_KEY}"},
            "nemo_guardrails_enabled": True,
        }
        findings = self.auditor.audit_nim_manifest(manifest)
        self.assertEqual(len(findings), 0)

    def test_hardcoded_ngc_key_and_unofficial_image(self):
        manifest = {
            "image": "docker.io/randomuser/nim-llama:latest",
            "env": {"NGC_API_KEY": "nvapi-secretkey1234567890"},
            "nemo_guardrails_enabled": True,
        }
        findings = self.auditor.audit_nim_manifest(manifest)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("NIM-UNOFFICIAL-CONTAINER-REGISTRY", rule_ids)
        self.assertIn("NIM-HARDCODED-NGC-API-KEY", rule_ids)
        self.assertTrue(any(f.severity == RiskLevel.CRITICAL for f in findings))


if __name__ == "__main__":
    unittest.main()
