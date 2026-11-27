"""
Unit tests validating Vector Index security analyzer.
"""

import unittest
from scanner.analyzers.vector_index_analyzer import VectorIndexAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestVectorIndexAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = VectorIndexAnalyzer()

    def test_clean_header(self):
        header = b"IxFI\x00\x00\x00\x00"
        findings = self.analyzer.audit_index_header(header)
        self.assertEqual(len(findings), 0)

    def test_disguised_pe(self):
        header = b"MZ\x90\x00\x03\x00"
        findings = self.analyzer.audit_index_header(header)
        self.assertTrue(any(f.rule_id == "VECTOR-INDEX-DISGUISED-NATIVE-BINARY" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_excessive_dimension(self):
        findings = self.analyzer.audit_index_parameters(dimension=1000000, num_vectors=100)
        self.assertTrue(any(f.rule_id == "VECTOR-INDEX-INVALID-DIMENSION" for f in findings))


if __name__ == "__main__":
    unittest.main()
