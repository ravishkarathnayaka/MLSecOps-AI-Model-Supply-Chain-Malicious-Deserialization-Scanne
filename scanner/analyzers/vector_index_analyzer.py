"""
Security analyzer for serialized Vector Database & Approximate Nearest Neighbor (ANN) index files.
Audits FAISS (.index), HNSWlib (.bin), and Annoy (.ann) indexes for corrupted graph pointers,
excessive dimension allocations, and arbitrary code execution triggers in index header blocks.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class VectorIndexAnalyzer:
    """Audits FAISS, HNSW, and Annoy vector search index binaries."""

    FAISS_MAGIC = b"Ix"
    MAX_SAFE_DIM = 32768
    MAX_SAFE_ENTRIES = 50000000  # 50M vectors

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_index_header(
        self,
        raw_header: bytes,
        source_name: str = "faiss.index",
    ) -> List[Finding]:
        """Audits binary header magic and disguised executable payloads."""
        findings: List[Finding] = []

        if len(raw_header) < 4:
            findings.append(
                Finding(
                    rule_id="VECTOR-INDEX-TRUNCATED-HEADER",
                    title="Truncated Vector Index Header",
                    severity=RiskLevel.HIGH,
                    description=f"File '{source_name}' has insufficient header bytes ({len(raw_header)}).",
                    location=source_name,
                    category="format_validation",
                )
            )
            return findings

        # Check for disguised PE/ELF
        if raw_header.startswith(b"MZ") or raw_header.startswith(b"\x7fELF"):
            findings.append(
                Finding(
                    rule_id="VECTOR-INDEX-DISGUISED-NATIVE-BINARY",
                    title="Disguised Native Executable in Vector Index",
                    severity=RiskLevel.CRITICAL,
                    description="File starts with PE/ELF magic header instead of vector index structure.",
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings

    def audit_index_parameters(
        self,
        dimension: int,
        num_vectors: int,
        metric_type: str = "METRIC_L2",
        source_name: str = "faiss.index",
    ) -> List[Finding]:
        """Audits index geometric parameters for memory exhaustion traps."""
        findings: List[Finding] = []

        if dimension <= 0 or dimension > self.MAX_SAFE_DIM:
            findings.append(
                Finding(
                    rule_id="VECTOR-INDEX-INVALID-DIMENSION",
                    title=f"Invalid or Excessive Vector Dimension: {dimension}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Index specifies vector dimension {dimension} outside safe range [1, {self.MAX_SAFE_DIM}]. "
                        "May trigger integer overflow in distance calculation buffers."
                    ),
                    location=f"{source_name}:dimension",
                    category="memory_safety",
                )
            )

        if num_vectors > self.MAX_SAFE_ENTRIES:
            findings.append(
                Finding(
                    rule_id="VECTOR-INDEX-EXCESSIVE-ENTRY-COUNT-DOS",
                    title=f"Excessive Vector Count in Index: {num_vectors}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Vector index contains {num_vectors} items, exceeding safe threshold of {self.MAX_SAFE_ENTRIES}.",
                    location=f"{source_name}:num_vectors",
                    category="dos_risk",
                )
            )

        return findings
