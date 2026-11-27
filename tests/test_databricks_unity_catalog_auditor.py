"""
Unit tests validating Databricks Unity Catalog auditor.
"""

import unittest
from scanner.integrations.databricks_unity_catalog_auditor import DatabricksUnityCatalogAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestDatabricksUnityCatalogAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = DatabricksUnityCatalogAuditor()

    def test_clean_model(self):
        model = {
            "name": "churn_predictor",
            "storage_location": "s3://secure-bucket/models/v1",
            "tags": {"security_level": "confidential", "owner": "mlops-team", "security_scan_passed": "true"},
            "aliases": {"champion": "1"},
        }
        findings = self.auditor.audit_model_metadata(model)
        self.assertEqual(len(findings), 0)

    def test_insecure_storage_location(self):
        model = {
            "name": "bad_model",
            "storage_location": "http://insecure-cdn.internal/model.bin",
            "tags": {"security_level": "low", "owner": "dev"},
        }
        findings = self.auditor.audit_model_metadata(model)
        self.assertTrue(any(f.rule_id == "DATABRICKS-INSECURE-STORAGE-LOCATION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_prod_alias_without_scan(self):
        model = {
            "name": "unscanned_champion",
            "storage_location": "s3://models/v2",
            "tags": {"security_level": "high", "owner": "data"},
            "aliases": {"champion": "2"},
        }
        findings = self.auditor.audit_model_metadata(model)
        self.assertTrue(any(f.rule_id == "DATABRICKS-PROD-ALIAS-WITHOUT-SCAN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
