"""
Unit tests validating Speculative Decoding draft security rules.
"""

import unittest
from scanner.rules.speculative_decoding_draft_rules import SpeculativeDecodingDraftRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestSpeculativeDecodingDraftRules(unittest.TestCase):
    def test_clean_speculative_config(self):
        config = {
            "num_speculative_tokens": 5,
            "measured_acceptance_rate": 0.65,
        }
        findings = SpeculativeDecodingDraftRules.audit_speculative_config(config)
        self.assertEqual(len(findings), 0)

    def test_low_acceptance_rate_dos(self):
        config = {
            "num_speculative_tokens": 5,
            "measured_acceptance_rate": 0.05,  # 5% < 25%
        }
        findings = SpeculativeDecodingDraftRules.audit_speculative_config(config)
        self.assertTrue(any(f.rule_id == "SPECULATIVE-LOW-ACCEPTANCE-RATE-DEGRADATION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_vocab_overflow_mismatch(self):
        findings = SpeculativeDecodingDraftRules.check_vocabulary_alignment(
            target_vocab_size=32000,
            draft_vocab_size=32064,  # draft has more tokens than target
        )
        self.assertTrue(any(f.rule_id == "SPECULATIVE-VOCAB-OVERFLOW-MISMATCH" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
