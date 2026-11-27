"""
Unit tests validating Linkerd policy generator.
"""

import unittest
from admission_gate.linkerd_policy_generator import LinkerdPolicyGenerator


class TestLinkerdPolicyGenerator(unittest.TestCase):
    def test_server_manifest(self):
        manifest = LinkerdPolicyGenerator.generate_server_manifest(
            server_name="triton-server",
            namespace="triton-prod",
            port=8001,
        )
        self.assertEqual(manifest["apiVersion"], "policy.linkerd.io/v1beta1")
        self.assertEqual(manifest["kind"], "Server")
        self.assertEqual(manifest["spec"]["port"], 8001)

    def test_authorization_policy(self):
        policy = LinkerdPolicyGenerator.generate_authorization_policy(
            policy_name="allow-auth",
            namespace="ml-serving",
            target_server_name="triton-server",
            allowed_service_accounts=["ingress-sa"],
        )
        self.assertEqual(policy["apiVersion"], "policy.linkerd.io/v1alpha1")
        self.assertEqual(policy["kind"], "AuthorizationPolicy")
        self.assertEqual(len(policy["spec"]["requiredAuthenticationRefs"]), 1)


if __name__ == "__main__":
    unittest.main()
