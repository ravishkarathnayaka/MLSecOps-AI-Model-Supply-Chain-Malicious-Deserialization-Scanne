"""
Unit tests validating EXL2 static quantization security analysis.
"""

import json
import unittest
from scanner.analyzers.exl2_analyzer import EXL2Analyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestEXL2Analyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = EXL2Analyzer()

    def test_clean_exl2_manifest(self):
        manifest = {
            "bits_per_weight": 4.5,
            "shards": ["output.safetensors", "output-00001.safetensors"],
        }
        findings = self.analyzer.validate_measurement_manifest(json.dumps(manifest))
        self.assertEqual(len(findings), 0)

    def test_anomalous_bpw_flagged(self):
        manifest = {"bits_per_weight": 16.0}  # Excessive BPW for EXL2
        findings = self.analyzer.validate_measurement_manifest(json.dumps(manifest))
        self.assertTrue(any(f.rule_id == "EXL2-ANOMALOUS-BPW" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_shard_path_traversal_flagged(self):
        manifest = {
            "bits_per_weight": 4.0,
            "shards": ["../../etc/shadow"],
        }
        findings = self.analyzer.validate_measurement_manifest(json.dumps(manifest))
        self.assertTrue(any(f.rule_id == "EXL2-SHARD-PATH-TRAVERSAL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
