"""
Unit tests validating KV-cache side-channel security rules.
"""

import unittest
from scanner.rules.kv_cache_sidechannel_rules import KVCacheSideChannelRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestKVCacheSideChannelRules(unittest.TestCase):
    def test_isolated_multitenant_cache(self):
        cfg = {
            "enable_prefix_caching": True,
            "multi_tenant": True,
            "kv_cache_tenant_isolation": True,
            "swap_space_gb": 0,
        }
        findings = KVCacheSideChannelRules.audit_kv_cache_config(cfg)
        self.assertEqual(len(findings), 0)

    def test_cross_tenant_prefix_leak(self):
        cfg = {
            "enable_prefix_caching": True,
            "multi_tenant": True,
            "kv_cache_tenant_isolation": False,
        }
        findings = KVCacheSideChannelRules.audit_kv_cache_config(cfg)
        self.assertTrue(any(f.rule_id == "KVCACHE-CROSS-TENANT-PREFIX-LEAK" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_unencrypted_swap_offload(self):
        cfg = {"enable_prefix_caching": False, "swap_space_gb": 16, "encrypt_kv_swap": False}
        findings = KVCacheSideChannelRules.audit_kv_cache_config(cfg)
        self.assertTrue(any(f.rule_id == "KVCACHE-UNENCRYPTED-SWAP-OFFLOAD" for f in findings))


if __name__ == "__main__":
    unittest.main()
