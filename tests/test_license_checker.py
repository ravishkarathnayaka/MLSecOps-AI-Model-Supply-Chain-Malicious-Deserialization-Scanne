"""
Unit tests validating AI model license compatibility and compliance checks.
"""

import unittest
from scanner.provenance.license_checker import ModelLicenseChecker
from scanner.rules.dangerous_symbols import RiskLevel


class TestModelLicenseChecker(unittest.TestCase):
    def setUp(self):
        self.checker = ModelLicenseChecker()

    def test_permissive_apache_license_passes(self):
        findings = self.checker.check_license("Apache-2.0", "clean_model")
        self.assertEqual(len(findings), 0)

    def test_permissive_mit_license_passes(self):
        findings = self.checker.check_license("MIT", "clean_model")
        self.assertEqual(len(findings), 0)

    def test_non_commercial_license_flagged(self):
        findings = self.checker.check_license("CC-BY-NC-4.0", "research_only_model")
        self.assertTrue(any(f.rule_id == "LICENSE-NON-COMMERCIAL-RESTRICTION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_viral_copyleft_flagged(self):
        findings = self.checker.check_license("AGPL-3.0", "copyleft_model")
        self.assertTrue(any(f.rule_id == "LICENSE-VIRAL-COPYLEFT-DETECTED" for f in findings))


if __name__ == "__main__":
    unittest.main()
