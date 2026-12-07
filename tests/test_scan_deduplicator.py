"""
Unit tests validating scan finding deduplicator and shard aggregator.
"""

import unittest
from scanner.core.scan_deduplicator import ScanDeduplicator
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestScanDeduplicator(unittest.TestCase):
    def test_exact_deduplication(self):
        f1 = Finding("RULE-1", "Issue", RiskLevel.HIGH, "Desc", "model.pkl", "deserialization")
        f2 = Finding("RULE-1", "Issue", RiskLevel.HIGH, "Desc", "model.pkl", "deserialization")
        unique, counts = ScanDeduplicator.deduplicate([f1, f2])
        self.assertEqual(len(unique), 1)
        self.assertEqual(list(counts.values())[0], 2)

    def test_shard_collapsing(self):
        f1 = Finding("FP-NAN", "NaN", RiskLevel.HIGH, "Desc", "model-00001-of-00004.safetensors:w", "adversarial_robustness")
        f2 = Finding("FP-NAN", "NaN", RiskLevel.HIGH, "Desc", "model-00002-of-00004.safetensors:w", "adversarial_robustness")
        unique, counts = ScanDeduplicator.deduplicate([f1, f2], collapse_shards=True)
        self.assertEqual(len(unique), 1)
        self.assertEqual(list(counts.values())[0], 2)


if __name__ == "__main__":
    unittest.main()
