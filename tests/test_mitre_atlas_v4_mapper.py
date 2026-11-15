"""
Unit tests validating MITRE ATLAS v4 threat matrix mapper.
"""

import unittest
from scanner.provenance.mitre_atlas_v4_mapper import MITREATLASv4Mapper
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestMITREATLASv4Mapper(unittest.TestCase):
    def test_empty_findings(self):
        result = MITREATLASv4Mapper.map_findings_to_atlas([])
        self.assertEqual(result["total_techniques_flagged"], 0)
        self.assertEqual(len(result["tactics_heatmap"]), 0)

    def test_mapping_deserialization_and_backdoor(self):
        findings = [
            Finding(
                rule_id="PICKLE-EXEC-RCE",
                title="RCE in Pickle",
                severity=RiskLevel.CRITICAL,
                description="Executes shell.",
                location="model.pkl",
                category="deserialization",
            ),
            Finding(
                rule_id="BACKDOOR-TRIGGER-SPUR",
                title="Backdoor Trigger",
                severity=RiskLevel.HIGH,
                description="Trigger token.",
                location="vocab.json",
                category="backdoor_heuristics",
            ),
        ]

        result = MITREATLASv4Mapper.map_findings_to_atlas(findings)
        self.assertEqual(result["total_techniques_flagged"], 2)
        heatmap = result["tactics_heatmap"]
        self.assertIn("Execution", heatmap)
        self.assertIn("Persistence", heatmap)


if __name__ == "__main__":
    unittest.main()
