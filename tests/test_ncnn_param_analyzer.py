"""
Unit tests validating Tencent NCNN param and bin security analyzer.
"""

import unittest
from scanner.analyzers.ncnn_param_analyzer import NCNNParamAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestNCNNParamAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = NCNNParamAnalyzer()

    def test_valid_param_graph(self):
        param_data = """7767517
3 3
Input            data             0 1 data 0=224 1=224 2=3
Convolution      conv1            1 1 data conv1 0=64 1=3 2=1 3=1 4=1 5=1 6=1728
ReLU             relu1            1 1 conv1 conv1_relu
"""
        findings = self.analyzer.parse_param_text(param_data, "resnet18.param")
        self.assertEqual(len(findings), 0)

    def test_custom_untrusted_layer(self):
        param_data = """7767517
2 2
Input            data             0 1 data
CustomExecLayer  backdoor         1 1 data backdoor_out
"""
        findings = self.analyzer.parse_param_text(param_data, "trojan.param")
        self.assertTrue(any(f.rule_id == "NCNN-UNTRUSTED-CUSTOM-LAYER" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_invalid_magic_header(self):
        param_data = """9999999
1 1
Input data 0 1 data
"""
        findings = self.analyzer.parse_param_text(param_data, "bad_magic.param")
        self.assertTrue(any(f.rule_id == "NCNN-INVALID-MAGIC-HEADER" for f in findings))

    def test_trailing_bytes_in_weights(self):
        findings = self.analyzer.check_weights_blob_alignment(
            expected_weight_bytes=10000,
            actual_bin_size=15000,
            source_name="model.bin",
        )
        self.assertTrue(any(f.rule_id == "NCNN-TRAILING-BYTES-IN-WEIGHTS" for f in findings))

    def test_truncated_weights(self):
        findings = self.analyzer.check_weights_blob_alignment(
            expected_weight_bytes=10000,
            actual_bin_size=5000,
            source_name="model.bin",
        )
        self.assertTrue(any(f.rule_id == "NCNN-TRUNCATED-WEIGHT-BLOB" for f in findings))


if __name__ == "__main__":
    unittest.main()
