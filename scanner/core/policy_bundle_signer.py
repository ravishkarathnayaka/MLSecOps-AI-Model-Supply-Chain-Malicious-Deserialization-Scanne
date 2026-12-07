"""
Deterministic Policy Bundle Signer & Integrity Verifier.
Signs scanner YAML/JSON policy bundles using HMAC-SHA256 over canonical JSON
and detects unauthorized tampering or silent policy weakening in CI/CD pipelines.
"""

import hashlib
import hmac
import json
from typing import Any, Dict, Tuple


class PolicyBundleSigner:
    """Signs and verifies MLSecOps policy bundles to prevent silent policy tampering."""

    @staticmethod
    def canonicalize_bundle(bundle: Dict[str, Any]) -> bytes:
        """Produces deterministic UTF-8 canonical JSON representation."""
        return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def compute_bundle_digest(cls, bundle: Dict[str, Any]) -> str:
        """Computes SHA-256 hex digest of canonical policy bundle."""
        return hashlib.sha256(cls.canonicalize_bundle(bundle)).hexdigest()

    @classmethod
    def sign_bundle(cls, bundle: Dict[str, Any], secret_key: str) -> Dict[str, Any]:
        """Creates a signed envelope containing the policy bundle, digest, and HMAC signature."""
        canonical = cls.canonicalize_bundle(bundle)
        digest = hashlib.sha256(canonical).hexdigest()
        sig = hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

        return {
            "policy_bundle": bundle,
            "integrity": {
                "algorithm": "HMAC-SHA256",
                "sha256_digest": digest,
                "signature": sig,
            },
        }

    @classmethod
    def verify_signed_envelope(cls, envelope: Dict[str, Any], secret_key: str) -> Tuple[bool, str]:
        """Verifies HMAC-SHA256 signature and SHA-256 digest of a policy envelope."""
        bundle = envelope.get("policy_bundle")
        integrity = envelope.get("integrity", {})
        expected_sig = integrity.get("signature", "")
        expected_digest = integrity.get("sha256_digest", "")

        if not isinstance(bundle, dict) or not expected_sig:
            return False, "Malformed policy envelope or missing signature."

        canonical = cls.canonicalize_bundle(bundle)
        actual_digest = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(actual_digest, expected_digest):
            return False, "Policy bundle SHA-256 digest mismatch (tampered payload)."

        actual_sig = hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual_sig, expected_sig):
            return False, "Invalid HMAC-SHA256 signature."

        return True, "Policy bundle signature verified."
