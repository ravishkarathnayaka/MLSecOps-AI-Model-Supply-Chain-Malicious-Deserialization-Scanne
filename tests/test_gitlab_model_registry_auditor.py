"""
Unit tests validating GitLab ML Model Registry auditor.
"""

import unittest
from scanner.integrations.gitlab_model_registry_auditor import GitLabModelRegistryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestGitLabModelRegistryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = GitLabModelRegistryAuditor()

    def test_clean_protected_version(self):
        info = {
            "model_name": "fraud-detector",
            "version": "2.0.0",
            "ci_pipeline": {"ref": "main", "protected_ref": True},
            "artifacts": [{"file_name": "model.safetensors", "sha256": "abc123"}],
        }
        findings = self.auditor.audit_model_version(info)
        self.assertEqual(len(findings), 0)

    def test_unprotected_branch_and_pickle(self):
        info = {
            "model_name": "fraud-detector",
            "version": "2.1.0-rc1",
            "ci_pipeline": {"ref": "feat/test", "protected_ref": False},
            "artifacts": [{"file_name": "weights.pkl", "sha256": ""}],
        }
        findings = self.auditor.audit_model_version(info)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("GITLAB-UNPROTECTED-BRANCH-MODEL-PUBLISH", rule_ids)
        self.assertIn("GITLAB-ARTIFACT-MISSING-SHA256", rule_ids)
        self.assertIn("GITLAB-UNSAFE-PICKLE-ARTIFACT", rule_ids)


if __name__ == "__main__":
    unittest.main()
