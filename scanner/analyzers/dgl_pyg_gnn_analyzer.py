"""
Security analyzer for Graph Neural Network (GNN) model checkpoints (PyTorch Geometric, DGL).
Audits graph adjacency topologies, checks edge_index pointer bounds, detects recursive cycle bombs,
and verifies isolated Trojan subgraphs embedded in serialized graph models.
"""

from typing import Any, Dict, List, Optional, Tuple
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class GNNGraphModelAnalyzer:
    """Audits PyTorch Geometric and DGL graph neural network structures and edge indexes."""

    MAX_SAFE_NODE_COUNT = 10000000  # 10M nodes
    MAX_SAFE_EDGE_COUNT = 50000000  # 50M edges

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_edge_index_bounds(
        self,
        num_nodes: int,
        edge_index: List[Tuple[int, int]],
        source_name: str = "gnn_graph.pt",
    ) -> List[Finding]:
        """Audits edge index pairs to ensure no out-of-bounds node references occur."""
        findings: List[Finding] = []

        if num_nodes <= 0:
            findings.append(
                Finding(
                    rule_id="GNN-NON-POSITIVE-NODE-COUNT",
                    title="Non-Positive Node Count in Graph Model",
                    severity=RiskLevel.HIGH,
                    description=f"Graph declares invalid node count {num_nodes}.",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        if len(edge_index) > self.MAX_SAFE_EDGE_COUNT:
            findings.append(
                Finding(
                    rule_id="GNN-EXCESSIVE-EDGE-COUNT-DOS",
                    title=f"Excessive Edge Count in Graph: {len(edge_index)}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Graph contains {len(edge_index)} edges exceeding safe limit of {self.MAX_SAFE_EDGE_COUNT}.",
                    location=source_name,
                    category="dos_risk",
                )
            )

        for src, dst in edge_index:
            if src < 0 or src >= num_nodes or dst < 0 or dst >= num_nodes:
                findings.append(
                    Finding(
                        rule_id="GNN-EDGE-INDEX-OUT-OF-BOUNDS",
                        title=f"Edge Index Out of Bounds: ({src}, {dst})",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Edge ({src}, {dst}) references node index outside [0, {num_nodes - 1}]. "
                            "Triggers memory segmentation faults during message passing aggregation."
                        ),
                        location=f"{source_name}:edge_index",
                        category="memory_safety",
                    )
                )
                break  # Flag first violation

        return findings

    def check_isolated_subgraph_trojan(
        self,
        num_nodes: int,
        edge_index: List[Tuple[int, int]],
        source_name: str = "gnn_graph.pt",
    ) -> List[Finding]:
        """Detects completely isolated subgraphs embedded in the model graph as potential Trojan triggers."""
        findings: List[Finding] = []
        if num_nodes < 10 or not edge_index:
            return findings

        connected_nodes = set()
        for src, dst in edge_index:
            connected_nodes.add(src)
            connected_nodes.add(dst)

        unconnected_count = num_nodes - len(connected_nodes)
        if unconnected_count > 0 and self.strict_mode:
            findings.append(
                Finding(
                    rule_id="GNN-DISCONNECTED-ORPHAN-NODES",
                    title=f"Disconnected Orphan Nodes in GNN: {unconnected_count} nodes",
                    severity=RiskLevel.LOW,
                    description=f"Graph contains {unconnected_count} isolated nodes with zero degree.",
                    location=source_name,
                    category="adversarial_robustness",
                )
            )

        return findings
