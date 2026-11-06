"""
Unit tests validating DagsHub repository and remote storage security audits.
"""

import unittest
from scanner.integrations.dagshub_auditor import DagshubAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestDagshubAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = DagshubAuditor()

    def test_clean_dagshub_url(self):
        url = "https://dagshub.com/org/repo.git"
        findings = self.auditor.audit_repo_url(url)
        self.assertEqual(len(findings), 0)

    def test_insecure_http_flagged(self):
        url = "http://dagshub.com/org/repo.git"
        findings = self.auditor.audit_repo_url(url)
        self.assertTrue(any(f.rule_id == "DAGSHUB-INSECURE-HTTP-ENDPOINT" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_embedded_credentials_flagged(self):
        url = "https://user:token12345@dagshub.com/org/repo.git"
        findings = self.auditor.audit_repo_url(url)
        self.assertTrue(any(f.rule_id == "DAGSHUB-EMBEDDED-CREDENTIALS-IN-URL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_insecure_dvc_remote_flagged(self):
        findings = self.auditor.audit_dvc_remote_config("storage", "http://my-storage.org/dvc")
        self.assertTrue(any(f.rule_id == "DAGSHUB-INSECURE-DVC-STORAGE" for f in findings))


if __name__ == "__main__":
    unittest.main()
