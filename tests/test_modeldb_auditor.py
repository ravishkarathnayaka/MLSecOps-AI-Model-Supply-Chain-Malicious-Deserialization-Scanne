"""
Unit tests validating ModelDB artifact lineage and security auditor.
"""

import unittest
from scanner.integrations.modeldb_auditor import ModelDBAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestModelDBAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = ModelDBAuditor()

    def test_clean_modeldb_version(self):
        data = {
            "status": "STAGING",
            "artifacts": [
                {"artifact_type": "MODEL", "path": "model.safetensors", "sha256": "abcdef123456"},
            ],
            "lineage": {"datasets": ["dataset_v1"]},
        }
        findings = self.auditor.audit_model_version(data, "fraud_v2")
        self.assertEqual(len(findings), 0)

    def test_missing_checksum_flagged(self):
        data = {
            "status": "STAGING",
            "artifacts": [
                {"artifact_type": "MODEL", "path": "model.safetensors"},
            ],
        }
        findings = self.auditor.audit_model_version(data, "unverified_v1")
        self.assertTrue(any(f.rule_id == "MODELDB-MISSING-ARTIFACT-CHECKSUM" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_production_missing_lineage_flagged(self):
        data = {
            "status": "PRODUCTION",
            "artifacts": [
                {"artifact_type": "MODEL", "path": "model.safetensors", "sha256": "123456"},
            ],
            "lineage": {"datasets": []},
        }
        findings = self.auditor.audit_model_version(data, "prod_nolineage")
        self.assertTrue(any(f.rule_id == "MODELDB-PRODUCTION-MISSING-LINEAGE" for f in findings))


if __name__ == "__main__":
    unittest.main()
