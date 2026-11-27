"""
Unit tests validating Confidential Computing enclave admission guard.
"""

import unittest
from admission_gate.confidential_computing_enclave_guard import ConfidentialComputingEnclaveGuard
from scanner.rules.dangerous_symbols import RiskLevel


class TestConfidentialComputingEnclaveGuard(unittest.TestCase):
    def test_clean_enclave_pod(self):
        pod = {
            "metadata": {
                "annotations": {"confidential-computing.k8s.io/attestation": "tpm-quote-verified"}
            },
            "spec": {
                "runtimeClassName": "kata-qemu-snp",
            },
        }
        findings = ConfidentialComputingEnclaveGuard.audit_pod_enclave_spec(pod, requires_enclave=True)
        self.assertEqual(len(findings), 0)

    def test_missing_runtime_class(self):
        pod = {
            "metadata": {"annotations": {}},
            "spec": {},
        }
        findings = ConfidentialComputingEnclaveGuard.audit_pod_enclave_spec(pod, requires_enclave=True)
        self.assertTrue(any(f.rule_id == "ENCLAVE-MISSING-RUNTIME-CLASS" for f in findings))
        self.assertTrue(any(f.rule_id == "ENCLAVE-MISSING-ATTESTATION-ANNOTATION" for f in findings))


if __name__ == "__main__":
    unittest.main()
