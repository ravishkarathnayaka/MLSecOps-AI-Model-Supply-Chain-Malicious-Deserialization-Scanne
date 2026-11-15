"""
Unit tests validating TensorFlow Lite FlatBuffers security analyzer.
"""

import unittest
from scanner.analyzers.tflite_flatbuffer_analyzer import TFLiteFlatBufferAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestTFLiteFlatBufferAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = TFLiteFlatBufferAnalyzer(strict_mode=True)

    def test_valid_tflite_magic(self):
        valid_bytes = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00"
        findings = self.analyzer.analyze_bytes(valid_bytes, "valid_model.tflite")
        self.assertEqual(len(findings), 0)

    def test_invalid_magic_identifier(self):
        invalid_bytes = b"\x1c\x00\x00\x00FAKE\x00\x00\x00\x00"
        findings = self.analyzer.analyze_bytes(invalid_bytes, "fake_model.tflite")
        self.assertTrue(any(f.rule_id == "TFLITE-INVALID-MAGIC-IDENTIFIER" for f in findings))

    def test_disguised_native_executable(self):
        elf_bytes = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        findings = self.analyzer.analyze_bytes(elf_bytes, "trojan.tflite")
        self.assertTrue(any(f.rule_id == "TFLITE-DISGUISED-NATIVE-BINARY" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_dangerous_custom_operator(self):
        op_codes = ["CONV_2D", "FlexDelegate", "PyExecute", "RELU"]
        findings = self.analyzer.analyze_model_metadata(operator_codes=op_codes, tensors=[])
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("TFLITE-DANGEROUS-CUSTOM-OPERATOR", rule_ids)

    def test_negative_tensor_dimension(self):
        tensors = [
            {"name": "input_1", "shape": [1, -1, 224, 3], "buffer_size": 1024},
            {"name": "weights", "shape": [64, 3, 3, 3], "buffer_size": 2048},
        ]
        findings = self.analyzer.analyze_model_metadata(operator_codes=[], tensors=tensors)
        self.assertTrue(any(f.rule_id == "TFLITE-NEGATIVE-TENSOR-DIMENSION" for f in findings))


if __name__ == "__main__":
    unittest.main()
