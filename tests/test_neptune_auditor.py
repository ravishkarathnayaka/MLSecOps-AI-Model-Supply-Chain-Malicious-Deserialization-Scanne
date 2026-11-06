"""
Unit tests validating Neptune.ai model registry security auditor.
"""

import unittest
from scanner.integrations.neptune_auditor import NeptuneModelAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestNeptuneAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = NeptuneModelAuditor()

    def test_clean_safetensors_production_version(self):
        record = {
            "stage": "production",
            "tags": ["release_v1", "audited"],
            "artifacts": [
                {"name": "weights.safetensors", "sha256": "abcdef1234567890"},
                {"name": "config.json", "sha256": "123456abcdef7890"},
            ],
        }
        findings = self.auditor.audit_model_version(record, "MOD-101")
        self.assertEqual(len(findings), 0)

    def test_quarantined_tag_flagged(self):
        record = {
            "stage": "staging",
            "tags": ["quarantined"],
            "artifacts": [],
        }
        findings = self.auditor.audit_model_version(record, "MOD-99")
        self.assertTrue(any(f.rule_id == "NEPTUNE-TAGGED-QUARANTINED" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_missing_digest_flagged(self):
        record = {
            "stage": "staging",
            "artifacts": [{"name": "model.safetensors"}],
        }
        findings = self.auditor.audit_model_version(record, "MOD-50")
        self.assertTrue(any(f.rule_id == "NEPTUNE-MISSING-ARTIFACT-DIGEST" for f in findings))

    def test_prod_pickle_artifact_flagged(self):
        record = {
            "stage": "production",
            "artifacts": [{"name": "pytorch_model.bin", "sha256": "1234"}],
        }
        findings = self.auditor.audit_model_version(record, "MOD-1")
        self.assertTrue(any(f.rule_id == "NEPTUNE-PROD-LEGACY-DESERIALIZATION" for f in findings))


if __name__ == "__main__":
    unittest.main()
