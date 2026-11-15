"""
Unit tests validating DAG model lineage and origin tracker.
"""

import unittest
from scanner.provenance.model_lineage_tracker import ModelLineageTracker, LineageNode
from scanner.rules.dangerous_symbols import RiskLevel


class TestModelLineageTracker(unittest.TestCase):
    def setUp(self):
        self.tracker = ModelLineageTracker()

    def test_complete_valid_lineage(self):
        root = LineageNode("node-1", "base", "Llama-3-8B", "hash1", is_signed=True)
        sft = LineageNode("node-2", "sft", "Llama-3-8B-Instruct", "hash2", parent_ids=["node-1"], is_signed=True)
        quant = LineageNode("node-3", "quantize", "Llama-3-8B-Q4_K_M", "hash3", parent_ids=["node-2"], is_signed=True)

        self.tracker.add_node(root)
        self.tracker.add_node(sft)
        self.tracker.add_node(quant)

        findings = self.tracker.audit_lineage()
        self.assertEqual(len(findings), 0)

    def test_broken_parent_chain(self):
        node = LineageNode("node-2", "lora", "MyAdapter", "hash2", parent_ids=["missing-parent-node"])
        self.tracker.add_node(node)

        findings = self.tracker.audit_lineage()
        self.assertTrue(any(f.rule_id == "LINEAGE-BROKEN-PARENT-CHAIN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_unsigned_quantization_stage(self):
        root = LineageNode("node-1", "base", "BaseModel", "hash1", is_signed=True)
        quant = LineageNode("node-2", "quantize", "QuantModel", "hash2", parent_ids=["node-1"], is_signed=False)

        self.tracker.add_node(root)
        self.tracker.add_node(quant)

        findings = self.tracker.audit_lineage()
        self.assertTrue(any(f.rule_id == "LINEAGE-UNSIGNED-DERIVATIVE-TRANSFORMATION" for f in findings))


if __name__ == "__main__":
    unittest.main()
