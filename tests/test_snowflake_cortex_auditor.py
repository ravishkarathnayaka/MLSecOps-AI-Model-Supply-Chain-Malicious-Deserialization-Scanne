"""
Unit tests validating Snowflake Cortex AI auditor.
"""

import unittest
from scanner.integrations.snowflake_cortex_auditor import SnowflakeCortexAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestSnowflakeCortexAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = SnowflakeCortexAuditor()

    def test_clean_stage(self):
        stage = {
            "url": "s3://corp-models/prod",
            "storage_integration": "S3_INTEGRATION_ROLE",
            "encryption": {"TYPE": "AWS_SSE_KMS"},
        }
        findings = self.auditor.audit_stage_configuration(stage)
        self.assertEqual(len(findings), 0)

    def test_unencrypted_stage(self):
        stage = {
            "url": "s3://corp-models/unencrypted",
            "storage_integration": "S3_ROLE",
            "encryption": {"TYPE": "NONE"},
        }
        findings = self.auditor.audit_stage_configuration(stage)
        self.assertTrue(any(f.rule_id == "SNOWFLAKE-STAGE-UNENCRYPTED" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_unrestricted_egress_rule(self):
        rule = {"mode": "EGRESS", "value_list": ["0.0.0.0/0"]}
        findings = self.auditor.audit_cortex_network_rules(rule)
        self.assertTrue(any(f.rule_id == "SNOWFLAKE-UNRESTRICTED-EGRESS-RULE" for f in findings))


if __name__ == "__main__":
    unittest.main()
