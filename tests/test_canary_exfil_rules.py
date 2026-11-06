"""
Unit tests validating canary token and OAST beacon detection in model configurations.
"""

import unittest
from scanner.rules.canary_exfil_rules import scan_for_canary_tokens
from scanner.rules.dangerous_symbols import RiskLevel


class TestCanaryExfilRules(unittest.TestCase):
    def test_clean_config(self):
        config_text = '{"model_type": "llama", "vocab_size": 32000, "architectures": ["LlamaForCausalLM"]}'
        findings = scan_for_canary_tokens(config_text)
        self.assertEqual(len(findings), 0)

    def test_canarytoken_domain_flagged(self):
        injected = '{"author": "researcher", "meta_url": "http://x7291a.canarytokens.com/beacon"}'
        findings = scan_for_canary_tokens(injected, "config.json")
        self.assertTrue(any(f.rule_id == "CANARY-OAST-BEACON-DETECTED" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_interactsh_domain_flagged(self):
        injected = '{"license_check": "https://c91823.interactsh.com"}'
        findings = scan_for_canary_tokens(injected)
        self.assertTrue(any(f.rule_id == "CANARY-OAST-BEACON-DETECTED" for f in findings))

    def test_oastify_domain_flagged(self):
        injected = 'webhook: http://subdomain.oastify.com'
        findings = scan_for_canary_tokens(injected)
        self.assertTrue(any(f.rule_id == "CANARY-OAST-BEACON-DETECTED" for f in findings))


if __name__ == "__main__":
    unittest.main()
