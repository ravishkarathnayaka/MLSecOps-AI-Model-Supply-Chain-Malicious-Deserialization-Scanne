"""
Unit tests validating deterministic policy bundle signer and verifier.
"""

import unittest
from scanner.core.policy_bundle_signer import PolicyBundleSigner


class TestPolicyBundleSigner(unittest.TestCase):
    def test_sign_and_verify_valid_bundle(self):
        bundle = {"fail_on": "HIGH", "allow_pickle": False, "max_score_drop": 5}
        envelope = PolicyBundleSigner.sign_bundle(bundle, secret_key="ci-signing-secret")
        ok, msg = PolicyBundleSigner.verify_signed_envelope(envelope, secret_key="ci-signing-secret")
        self.assertTrue(ok)
        self.assertIn("verified", msg.lower())

    def test_detect_tampered_bundle(self):
        bundle = {"fail_on": "HIGH", "allow_pickle": False}
        envelope = PolicyBundleSigner.sign_bundle(bundle, secret_key="ci-signing-secret")
        # Tamper with policy to weaken security
        envelope["policy_bundle"]["allow_pickle"] = True
        ok, msg = PolicyBundleSigner.verify_signed_envelope(envelope, secret_key="ci-signing-secret")
        self.assertFalse(ok)
        self.assertIn("mismatch", msg.lower())

    def test_wrong_key_rejected(self):
        bundle = {"fail_on": "CRITICAL"}
        envelope = PolicyBundleSigner.sign_bundle(bundle, secret_key="correct-key")
        ok, _ = PolicyBundleSigner.verify_signed_envelope(envelope, secret_key="wrong-key")
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
