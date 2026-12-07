"""
Unit tests validating SARIF v2.1.0 metadata enricher.
"""

import unittest
from scanner.core.sarif_v21_enricher import SARIFv21Enricher
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestSARIFv21Enricher(unittest.TestCase):
    def test_enriched_sarif_generation(self):
        findings = [
            Finding(
                rule_id="PICKLE-RCE-001",
                title="Unsafe Pickle Deserialization",
                severity=RiskLevel.CRITICAL,
                description="Found os.system in pickle stream.",
                location="weights/model.pkl",
                category="deserialization",
            )
        ]
        sarif = SARIFv21Enricher.build_enriched_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["properties"]["cwe"], "CWE-502")
        self.assertEqual(result["properties"]["mitre_atlas"], "AML.T0048")
        rule = run["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["properties"]["security-severity"], "9.5")


if __name__ == "__main__":
    unittest.main()
