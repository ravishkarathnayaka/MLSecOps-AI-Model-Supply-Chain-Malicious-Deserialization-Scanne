"""
Unit tests validating Google Cloud Vertex AI Model Registry auditor.
"""

import unittest
from scanner.integrations.vertex_ai_model_registry_auditor import VertexAIModelRegistryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestVertexAIModelRegistryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = VertexAIModelRegistryAuditor()

    def test_clean_model(self):
        model = {
            "name": "projects/123/locations/us-central1/models/gemini-custom",
            "containerSpec": {
                "imageUri": "us-docker.pkg.dev/vertex-ai/prediction/tf2-cpu.2-11@sha256:abcdef1234567890",
            },
            "encryptionSpec": {"kmsKeyName": "projects/123/locations/us/keyRings/my-ring/cryptoKeys/key1"},
        }
        findings = self.auditor.audit_model_resource(model)
        self.assertEqual(len(findings), 0)

    def test_unpinned_container_tag(self):
        model = {
            "name": "projects/123/locations/us-central1/models/risky-model",
            "containerSpec": {
                "imageUri": "us-docker.pkg.dev/vertex-ai/prediction/tf2-cpu:latest",
            },
        }
        findings = self.auditor.audit_model_resource(model)
        self.assertTrue(any(f.rule_id == "VERTEX-UNPINNED-CONTAINER-DIGEST" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)


if __name__ == "__main__":
    unittest.main()
