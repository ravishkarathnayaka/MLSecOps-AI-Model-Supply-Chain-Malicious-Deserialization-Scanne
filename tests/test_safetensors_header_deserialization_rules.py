"""
Unit tests validating Safetensors JSON header and memory aliasing rules.
"""

import unittest
from scanner.rules.safetensors_header_deserialization_rules import SafetensorsHeaderDeserializationRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestSafetensorsHeaderDeserializationRules(unittest.TestCase):
    def test_benign_header(self):
        header = {"weight1": {"dtype": "F32", "shape": [10, 10], "data_offsets": [0, 400]}}
        findings = SafetensorsHeaderDeserializationRules.audit_json_header_depth(header)
        self.assertEqual(len(findings), 0)

    def test_excessive_json_depth(self):
        # Create deeply nested dict
        nested = {"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}}
        findings = SafetensorsHeaderDeserializationRules.audit_json_header_depth(nested)
        self.assertTrue(any(f.rule_id == "SAFETENSORS-EXCESSIVE-JSON-NESTING" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_overlapping_memory_slices(self):
        offsets = {
            "tensor_a": (0, 1000),
            "tensor_b": (800, 1800),  # overlaps with tensor_a (800 < 1000)
        }
        findings = SafetensorsHeaderDeserializationRules.audit_tensor_offset_slices(offsets, total_file_size=5000)
        self.assertTrue(any(f.rule_id == "SAFETENSORS-OVERLAPPING-MEMORY-SLICES" for f in findings))

    def test_out_of_bounds_offset(self):
        offsets = {
            "tensor_large": (0, 100000),
        }
        findings = SafetensorsHeaderDeserializationRules.audit_tensor_offset_slices(offsets, total_file_size=5000)
        self.assertTrue(any(f.rule_id == "SAFETENSORS-OFFSET-OUT-OF-BOUNDS" for f in findings))


if __name__ == "__main__":
    unittest.main()
