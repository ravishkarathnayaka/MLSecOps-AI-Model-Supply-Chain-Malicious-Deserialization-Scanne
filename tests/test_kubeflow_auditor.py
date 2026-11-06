"""
Unit tests validating Kubeflow Pipelines (KFP) pipeline spec auditor.
"""

import unittest
from scanner.integrations.kubeflow_auditor import KubeflowPipelineAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestKubeflowAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = KubeflowPipelineAuditor()

    def test_clean_pipeline_spec(self):
        yaml_content = """
components:
  train-model:
    container:
      image: registry.example.com/ml/trainer:v1.2.0
      securityContext:
        privileged: false
"""
        findings = self.auditor.audit_pipeline_spec(yaml_content)
        self.assertEqual(len(findings), 0)

    def test_privileged_container_flagged(self):
        yaml_content = """
components:
  evaluate-model:
    container:
      image: registry.example.com/ml/eval:v1.0.0
      securityContext:
        privileged: true
"""
        findings = self.auditor.audit_pipeline_spec(yaml_content)
        self.assertTrue(any(f.rule_id == "KFP-PRIVILEGED-COMPONENT-CONTAINER" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_latest_image_tag_flagged(self):
        yaml_content = """
components:
  preprocess:
    container:
      image: python:latest
"""
        findings = self.auditor.audit_pipeline_spec(yaml_content)
        self.assertTrue(any(f.rule_id == "KFP-UNPINNED-IMAGE-TAG" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)


if __name__ == "__main__":
    unittest.main()
