"""
Unit tests validating Qualcomm QNN & DLC container analyzer.
"""

import unittest
from scanner.analyzers.qualcomm_qnn_analyzer import QualcommQNNAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestQualcommQNNAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = QualcommQNNAnalyzer()

    def test_clean_container(self):
        raw = b"\xd5\x0a\xd1\x0c\x01\x00\x00\x00"
        findings = self.analyzer.audit_dlc_bytes(raw)
        self.assertEqual(len(findings), 0)

    def test_disguised_executable(self):
        raw = b"\x7fELF\x02\x01\x01\x00"
        findings = self.analyzer.audit_dlc_bytes(raw)
        self.assertTrue(any(f.rule_id == "QNN-DISGUISED-NATIVE-EXECUTABLE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_dangerous_hexagon_op(self):
        ops = ["Conv2D", "QnnCustomHexagonOp", "ReLU"]
        findings = self.analyzer.audit_qnn_graph_operators(ops)
        self.assertTrue(any(f.rule_id == "QNN-DANGEROUS-HEXAGON-CUSTOM-OP" for f in findings))


if __name__ == "__main__":
    unittest.main()
