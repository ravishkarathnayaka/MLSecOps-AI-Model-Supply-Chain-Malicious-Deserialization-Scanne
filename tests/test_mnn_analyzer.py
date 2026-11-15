"""
Unit tests validating Alibaba MNN mobile model security analyzer.
"""

import unittest
from scanner.analyzers.mnn_analyzer import MNNAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestMNNAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = MNNAnalyzer()

    def test_file_too_small(self):
        findings = self.analyzer.analyze_bytes(b"mnn", "truncated.mnn")
        self.assertTrue(any(f.rule_id == "MNN-FILE-TOO-SMALL" for f in findings))

    def test_disguised_executable(self):
        findings = self.analyzer.analyze_bytes(b"MZ\x90\x00\x03\x00\x00\x00", "trojan.mnn")
        self.assertTrue(any(f.rule_id == "MNN-DISGUISED-NATIVE-BINARY" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_unverified_custom_op(self):
        subgraphs = [
            {
                "name": "main_graph",
                "nodes": [
                    {"name": "conv1", "op_type": "Convolution", "output_shapes": [[1, 32, 112, 112]]},
                    {"name": "exec_node", "op_type": "NativeShellOp", "output_shapes": [[1]]},
                ],
            }
        ]
        findings = self.analyzer.analyze_subgraphs(subgraphs, "model.mnn")
        self.assertTrue(any(f.rule_id == "MNN-UNVERIFIED-CUSTOM-OP" for f in findings))

    def test_negative_dimension_tampering(self):
        subgraphs = [
            {
                "name": "main_graph",
                "nodes": [
                    {"name": "bad_layer", "op_type": "Reshape", "output_shapes": [[1, -100, 4]]},
                ],
            }
        ]
        findings = self.analyzer.analyze_subgraphs(subgraphs, "model.mnn")
        self.assertTrue(any(f.rule_id == "MNN-NEGATIVE-DIMENSION-TAMPERING" for f in findings))


if __name__ == "__main__":
    unittest.main()
