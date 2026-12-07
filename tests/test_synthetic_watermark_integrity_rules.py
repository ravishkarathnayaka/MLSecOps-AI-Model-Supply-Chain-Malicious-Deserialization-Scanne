"""
Unit tests validating synthetic watermark integrity rules.
"""

import unittest
from scanner.rules.synthetic_watermark_integrity_rules import SyntheticWatermarkIntegrityRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestSyntheticWatermarkIntegrityRules(unittest.TestCase):
    def test_secure_watermark_config(self):
        cfg = {
            "watermark_enabled": True,
            "watermark_scheme": "synthid",
            "watermark_secret_key": "${VAULT_WATERMARK_KEY}",
        }
        findings = SyntheticWatermarkIntegrityRules.audit_watermark_config(cfg)
        self.assertEqual(len(findings), 0)

    def test_disabled_watermark(self):
        cfg = {"watermark_enabled": False}
        findings = SyntheticWatermarkIntegrityRules.audit_watermark_config(cfg)
        self.assertTrue(any(f.rule_id == "WATERMARK-DISABLED-IN-PRODUCTION" for f in findings))

    def test_hardcoded_secret_key(self):
        cfg = {
            "watermark_enabled": True,
            "watermark_scheme": "green_list",
            "watermark_logit_bias": 2.0,
            "watermark_secret_key": "raw-plaintext-seed-12345",
        }
        findings = SyntheticWatermarkIntegrityRules.audit_watermark_config(cfg)
        self.assertTrue(any(f.rule_id == "WATERMARK-HARDCODED-SEED-KEY" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)


if __name__ == "__main__":
    unittest.main()
