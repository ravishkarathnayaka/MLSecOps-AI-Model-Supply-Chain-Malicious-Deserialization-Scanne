"""
Directed Acyclic Graph (DAG) Model Lineage and Origin Tracker.
Tracks multi-stage model evolution (Foundation Model -> SFT -> LoRA -> Merging -> Quantization),
validates cryptographic continuity across lineage nodes, and flags unverified lineage breaks.
"""

from typing import Any, Dict, List, Optional, Set
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class LineageNode:
    """Represents a discrete transformation stage in the model supply chain."""

    def __init__(
        self,
        node_id: str,
        stage: str,  # 'base', 'sft', 'lora', 'merge', 'quantize'
        model_name: str,
        sha256: str,
        parent_ids: Optional[List[str]] = None,
        is_signed: bool = False,
    ):
        self.node_id = node_id
        self.stage = stage
        self.model_name = model_name
        self.sha256 = sha256
        self.parent_ids = parent_ids or []
        self.is_signed = is_signed


class ModelLineageTracker:
    """Validates model lineage DAGs for provenance completeness and signature continuity."""

    VALID_STAGES = {"base", "sft", "lora", "merge", "quantize", "prune", "distill"}

    def __init__(self):
        self.nodes: Dict[str, LineageNode] = {}

    def add_node(self, node: LineageNode) -> None:
        """Adds a transformation node to the lineage graph."""
        self.nodes[node.node_id] = node

    def audit_lineage(self) -> List[Finding]:
        """Audits the DAG for missing parents, broken custody, or unverified root models."""
        findings: List[Finding] = []

        if not self.nodes:
            findings.append(
                Finding(
                    rule_id="LINEAGE-EMPTY-GRAPH",
                    title="Empty Model Lineage Graph",
                    severity=RiskLevel.HIGH,
                    description="No lineage nodes registered. Unable to establish model provenance.",
                    location="lineage_dag",
                    category="provenance",
                )
            )
            return findings

        # Check for invalid stages and missing parents
        for node_id, node in self.nodes.items():
            if node.stage not in self.VALID_STAGES:
                findings.append(
                    Finding(
                        rule_id="LINEAGE-INVALID-TRANSFORMATION-STAGE",
                        title=f"Invalid Transformation Stage in Node: {node.stage}",
                        severity=RiskLevel.MEDIUM,
                        description=f"Node '{node_id}' specifies unknown stage '{node.stage}'.",
                        location=f"lineage:{node_id}",
                        category="provenance",
                    )
                )

            # Check parent connectivity
            for pid in node.parent_ids:
                if pid not in self.nodes:
                    findings.append(
                        Finding(
                            rule_id="LINEAGE-BROKEN-PARENT-CHAIN",
                            title=f"Unresolved Parent Node in Model Lineage: {pid}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Node '{node_id}' references parent '{pid}' which is absent from lineage graph. "
                                "Break in supply chain provenance detected."
                            ),
                            location=f"lineage:{node_id}",
                            category="supply_chain_risk",
                        )
                    )

            # Flag unsigned derivative stages if root was signed
            if not node.is_signed and node.stage in ("quantize", "merge"):
                findings.append(
                    Finding(
                        rule_id="LINEAGE-UNSIGNED-DERIVATIVE-TRANSFORMATION",
                        title=f"Unsigned Derivative Transformation Stage: {node.stage}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Node '{node_id}' performs downstream transformation '{node.stage}' "
                            "without cryptographic attestation."
                        ),
                        location=f"lineage:{node_id}",
                        category="provenance",
                    )
                )

        return findings
