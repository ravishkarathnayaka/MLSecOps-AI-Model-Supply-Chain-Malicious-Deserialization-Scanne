"""
Unit tests validating Microsoft Azure AI Foundry security auditor.
"""

import unittest
from scanner.integrations.azure_ai_foundry_auditor import AzureAIFoundryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestAzureAIFoundryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = AzureAIFoundryAuditor()

    def test_hardened_foundry_deployment(self):
        spec = {
            "name": "gpt4o-private",
            "auth_mode": "aad_token",
            "public_network_access": "Disabled",
            "content_safety": {"prompt_shields_enabled": True},
        }
        findings = self.auditor.audit_deployment_spec(spec)
        self.assertEqual(len(findings), 0)

    def test_exposed_deployment_without_shields(self):
        spec = {
            "name": "exposed-llm",
            "auth_mode": "key",
            "public_network_access": "Enabled",
            "content_safety": {"prompt_shields_enabled": False},
        }
        findings = self.auditor.audit_deployment_spec(spec)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("AZURE-FOUNDRY-PUBLIC-ENDPOINT-EXPOSED", rule_ids)
        self.assertIn("AZURE-FOUNDRY-PROMPT-SHIELDS-DISABLED", rule_ids)
        self.assertIn("AZURE-FOUNDRY-STATIC-KEY-AUTH", rule_ids)


if __name__ == "__main__":
    unittest.main()
