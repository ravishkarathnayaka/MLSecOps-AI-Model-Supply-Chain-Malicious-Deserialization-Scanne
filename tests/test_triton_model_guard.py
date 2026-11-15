"""
Unit tests validating NVIDIA Triton Inference Server admission guard.
"""

import unittest
from admission_gate.triton_model_guard import TritonModelGuard
from scanner.rules.dangerous_symbols import RiskLevel


class TestTritonModelGuard(unittest.TestCase):
    def test_clean_onnx_config(self):
        config = """
name: "resnet50"
platform: "onnxruntime_onnx"
backend: "onnxruntime"
max_batch_size: 128
input [
  {
    name: "input_0"
    data_type: TYPE_FP32
    dims: [ 3, 224, 224 ]
  }
]
"""
        findings = TritonModelGuard.audit_config_pbtxt(config)
        self.assertEqual(len(findings), 0)

    def test_unverified_custom_backend(self):
        config = """
name: "custom_model"
backend: "unverified_c_extension"
max_batch_size: 64
"""
        findings = TritonModelGuard.audit_config_pbtxt(config)
        self.assertTrue(any(f.rule_id == "TRITON-UNVERIFIED-CUSTOM-BACKEND" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_excessive_queue_delay(self):
        config = """
name: "batch_model"
backend: "tensorrt"
dynamic_batching {
  max_queue_delay_microseconds: 10000000
}
"""
        findings = TritonModelGuard.audit_config_pbtxt(config)
        self.assertTrue(any(f.rule_id == "TRITON-EXCESSIVE-QUEUE-DELAY-DOS" for f in findings))


if __name__ == "__main__":
    unittest.main()
