"""
Unit tests validating AWS Bedrock Guardrails auditor.
"""

import unittest
from scanner.integrations.aws_bedrock_guardrail_auditor import AWSBedrockGuardrailAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestAWSBedrockGuardrailAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = AWSBedrockGuardrailAuditor()

    def test_strong_guardrail(self):
        spec = {
            "contentPolicyConfig": {
                "filtersConfig": [{"type": "PROMPT_ATTACK", "inputStrength": "HIGH"}]
            },
            "sensitiveInformationPolicyConfig": {
                "piiEntitiesConfig": [
                    {"type": "CREDIT_DEBIT_CARD_NUMBER", "action": "BLOCK"},
                    {"type": "SSN", "action": "BLOCK"},
                    {"type": "AWS_ACCESS_KEY", "action": "ANONYMIZE"},
                ]
            },
            "contextualGroundingPolicyConfig": {
                "filtersConfig": [{"type": "GROUNDING", "threshold": 0.85}]
            },
        }
        findings = self.auditor.audit_guardrail_configuration(spec)
        self.assertEqual(len(findings), 0)

    def test_missing_prompt_attack_filter(self):
        spec = {
            "contentPolicyConfig": {"filtersConfig": []},
            "sensitiveInformationPolicyConfig": {"piiEntitiesConfig": []},
        }
        findings = self.auditor.audit_guardrail_configuration(spec)
        self.assertTrue(any(f.rule_id == "BEDROCK-WEAK-PROMPT-ATTACK-FILTER" for f in findings))
        self.assertTrue(any(f.rule_id == "BEDROCK-MISSING-CRITICAL-PII-FILTERS" for f in findings))


if __name__ == "__main__":
    unittest.main()
