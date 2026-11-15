"""
Unit tests validating VMware Harbor OCI registry auditor.
"""

import unittest
from scanner.integrations.harbor_registry_auditor import HarborRegistryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestHarborRegistryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = HarborRegistryAuditor()

    def test_clean_signed_artifact(self):
        artifact = {
            "digest": "sha256:11223344556677889900aabbccddeeff",
            "tags": [{"name": "v1.0.0"}, {"name": "sha256-1122.sig"}],
            "signatures": [{"tool": "cosign"}],
            "scan_overview": {
                "application/vnd.security.vulnerability.report; version=1.1": {
                    "scan_status": "Success",
                    "severity": "Low",
                }
            },
        }
        findings = self.auditor.audit_artifact_manifest(artifact)
        self.assertEqual(len(findings), 0)

    def test_unsigned_artifact(self):
        artifact = {
            "digest": "sha256:aabbccddeeff00112233445566778899",
            "tags": [{"name": "latest"}],
            "signatures": [],
            "scan_overview": {
                "application/vnd.security.vulnerability.report; version=1.1": {
                    "scan_status": "Success",
                    "severity": "Low",
                }
            },
        }
        findings = self.auditor.audit_artifact_manifest(artifact)
        self.assertTrue(any(f.rule_id == "HARBOR-UNSIGNED-OCI-MODEL-ARTIFACT" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_critical_vulnerability_container(self):
        artifact = {
            "digest": "sha256:99887766554433221100ffeeddccbbaa",
            "tags": [],
            "signatures": [{"tool": "cosign"}],
            "scan_overview": {
                "application/vnd.security.vulnerability.report; version=1.1": {
                    "scan_status": "Success",
                    "severity": "CRITICAL",
                }
            },
        }
        findings = self.auditor.audit_artifact_manifest(artifact)
        self.assertTrue(any(f.rule_id == "HARBOR-CRITICAL-VULNERABILITY-IN-CONTAINER" for f in findings))


if __name__ == "__main__":
    unittest.main()
