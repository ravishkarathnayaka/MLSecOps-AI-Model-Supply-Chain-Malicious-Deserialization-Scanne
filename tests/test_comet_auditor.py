"""
Unit tests validating Comet.ml model registry security auditor.
"""

import unittest
from scanner.integrations.comet_auditor import CometModelAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestCometModelAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = CometModelAuditor()

    def test_clean_comet_model(self):
        data = {
            "status": "active",
            "assets": [
                {"fileName": "model.safetensors", "remoteUri": "https://storage.googleapis.com/bucket/m.safetensors"},
            ],
        }
        findings = self.auditor.audit_model_details(data, "fraud-detector")
        self.assertEqual(len(findings), 0)

    def test_insecure_http_link_flagged(self):
        data = {
            "status": "staging",
            "assets": [
                {"fileName": "weights.safetensors", "remoteUri": "http://insecure-cdn.org/weights.safetensors"},
            ],
        }
        findings = self.auditor.audit_model_details(data, "bert-nlp")
        self.assertTrue(any(f.rule_id == "COMET-INSECURE-HTTP-ASSET-LINK" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_active_pickle_flagged(self):
        data = {
            "status": "active",
            "assets": [
                {"fileName": "pytorch_model.bin", "remoteUri": "s3://prod-bucket/pytorch_model.bin"},
            ],
        }
        findings = self.auditor.audit_model_details(data, "active-legacy")
        self.assertTrue(any(f.rule_id == "COMET-ACTIVE-LEGACY-PICKLE-MODEL" for f in findings))


if __name__ == "__main__":
    unittest.main()
