"""
Unit tests validating JFrog Artifactory ML model auditor.
"""

import unittest
from scanner.integrations.artifactory_auditor import ArtifactoryModelAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestArtifactoryModelAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = ArtifactoryModelAuditor()

    def test_clean_scanned_item(self):
        item = {
            "path": "/models/v1/llama3.safetensors",
            "checksums": {"sha256": "abcdef1234567890"},
            "properties": {"xray.scanned": ["true"], "xray.blocked": ["false"]},
        }
        findings = self.auditor.audit_item_metadata(item, "ml-models-release")
        self.assertEqual(len(findings), 0)

    def test_missing_sha256(self):
        item = {
            "path": "/models/v1/unknown.bin",
            "checksums": {"sha1": "abcdef"},
            "properties": {"xray.scanned": ["true"]},
        }
        findings = self.auditor.audit_item_metadata(item, "ml-models-staging")
        self.assertTrue(any(f.rule_id == "ARTIFACTORY-MISSING-SHA256" for f in findings))

    def test_xray_blocked_item(self):
        item = {
            "path": "/models/compromised.onnx",
            "checksums": {"sha256": "1234"},
            "properties": {"xray.scanned": ["true"], "xray.blocked": ["true"]},
        }
        findings = self.auditor.audit_item_metadata(item, "ml-models-release")
        self.assertTrue(any(f.rule_id == "ARTIFACTORY-QUARANTINED-ARTIFACT-PROMOTION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
