"""
Unit tests validating C2PA v2.1 Content Credentials manifest auditor.
"""

import unittest
from scanner.provenance.c2pa_manifest_auditor import C2PAManifestAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestC2PAManifestAuditor(unittest.TestCase):
    def test_valid_c2pa_manifest(self):
        manifest = {
            "claim_generator": "MLSecOps-C2PA-Signer/2.1",
            "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created"}]}}],
            "signature_info": {"issuer": "DigiCert Trusted Root", "cert_serial_number": "99887766"},
            "validation_status": [],
        }
        findings = C2PAManifestAuditor.audit_manifest(manifest)
        self.assertEqual(len(findings), 0)

    def test_validation_hash_mismatch(self):
        manifest = {
            "claim_generator": "Signer",
            "assertions": [],
            "signature_info": {"issuer": "CA", "cert_serial_number": "1234"},
            "validation_status": [{"code": "assertion.hashedURI.mismatch", "explanation": "Tampered asset bytes"}],
        }
        findings = C2PAManifestAuditor.audit_manifest(manifest)
        self.assertTrue(any(f.rule_id == "C2PA-VALIDATION-FAILURE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
