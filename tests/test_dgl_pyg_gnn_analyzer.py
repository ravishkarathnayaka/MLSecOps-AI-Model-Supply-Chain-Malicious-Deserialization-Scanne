"""
Unit tests validating GNN graph model analyzer.
"""

import unittest
from scanner.analyzers.dgl_pyg_gnn_analyzer import GNNGraphModelAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestGNNGraphModelAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = GNNGraphModelAnalyzer(strict_mode=True)

    def test_clean_graph(self):
        edges = [(0, 1), (1, 2), (2, 3), (3, 0)]
        findings = self.analyzer.audit_edge_index_bounds(4, edges)
        self.assertEqual(len(findings), 0)

    def test_out_of_bounds_edge(self):
        edges = [(0, 1), (1, 99)]  # 99 is >= 10
        findings = self.analyzer.audit_edge_index_bounds(10, edges)
        self.assertTrue(any(f.rule_id == "GNN-EDGE-INDEX-OUT-OF-BOUNDS" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_negative_node_count(self):
        findings = self.analyzer.audit_edge_index_bounds(-5, [])
        self.assertTrue(any(f.rule_id == "GNN-NON-POSITIVE-NODE-COUNT" for f in findings))


if __name__ == "__main__":
    unittest.main()
